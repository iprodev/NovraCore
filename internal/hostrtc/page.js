// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The script of the page the host's WebView loads: it opens the data
// channels the app asks for, each with a peer connection of its own, and
// tells what comes. The app and the page speak JSON over a port:
//
//   app to page: {op: "open", id, answer, servers}, {op: "send", id, seq,
//                data}, {op: "close", id}
//   page to app: {op: "opened", id}, {op: "data", id, data}, {op: "sent",
//                id, seq}, {op: "closed", id, failure, unable}, {op: "none",
//                id, text}, {op: "note", id, text}
//
// data is base64. "sent" tells that the channel's buffer is low with
// message seq in it: the app sends no more than a window ahead of that.
// "note" tells how the connection goes (ICE's states, a relay's errors),
// for the log. A connection that cannot open is ended as soon as that is
// known, with why: no relay gave an address, no pair of addresses could
// be tried, or ICE failed; and with unable where it is the browser that
// cannot open one, whatever the network: it does not take what it is
// given, or is known to find no address of the device. "none" tells that
// it has found none for a while, which may be that, or that the device is
// on no network; the connection goes on.

function novraRTC(port) {
  const conns = new Map();
  const say = (m) => port.postMessage(JSON.stringify(m));

  const enc = (buf) => {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    }
    return btoa(s);
  };
  const dec = (s) => {
    const bin = atob(s);
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
  };

  const end = (id, failure, unable) => {
    const c = conns.get(id);
    if (!c) return;
    conns.delete(id);
    try { c.pc.close(); } catch (e) {}
    say({op: 'closed', id, failure, unable: !!unable});
  };
  const tell = (id) => {
    const c = conns.get(id);
    if (c && c.sent > c.told) {
      c.told = c.sent;
      say({op: 'sent', id, seq: c.sent});
    }
  };

  // family names an address's family, for what is told: the address
  // itself may be hidden in the log.
  const family = (a) => {
    a = a.replace(/^\[|\]$/g, '');
    return (a.includes(':') ? 'IPv6 ' : 'IPv4 ') + a;
  };

  const why = (c, what) => {
    let s = what;
    if (c.relays.length) s += '; the relays gave ' + c.relays.map(family).join(', ');
    if (c.server) s += '; the server is at ' + family(c.server);
    if (c.errors.length) s += '; ' + c.errors.join('; ');
    return s;
  };

  // check ends a connection not open that has no pair of addresses to
  // try: ICE would wait on it for ever.
  const check = async (id) => {
    const c = conns.get(id);
    if (!c || c.opened) return;
    let pairs = 0;
    try {
      const stats = await c.pc.getStats();
      stats.forEach((r) => { if (r.type === 'candidate-pair') pairs++; });
    } catch (e) {
      return;
    }
    if (pairs === 0 && conns.get(id) === c && !c.opened) end(id, why(c, 'no pair of addresses could be tried'));
  };

  // Chrome before 85 finds no address of the device in an app on Android 11
  // or later, which refuses the question it puts to the system
  // (RTM_GETLINK): its peer connections gather for ever, and say nothing.
  // That one is known by its name, until it is seen to find one. Any other
  // that has found none so far is given TIME, and little of it once that was
  // not enough.
  const [chrome, android] = [/ Chrome\/(\d+)/, / Android (\d+)/].map((r) => +(r.exec(navigator.userAgent) || [])[1]);
  const blind = chrome < 85 && android >= 11;
  const browser = 'the browser' + (chrome ? ' (Chrome ' + chrome + ')' : '');
  let finds = false, late = false;
  const TIME = 2000;

  // read gives an address the browser found, and of which kind it is. They
  // are in the candidate's text, and before Chrome 74 nowhere else. A
  // browser that found none may say that it is done, with no candidate.
  const read = (e) => {
    const m = /^candidate:\S+ \d+ \S+ \d+ (\S+) \d+ typ (\S+)/.exec(e.candidate && e.candidate.candidate);
    if (m) finds = true;
    return m ? {address: m[1], type: m[2]} : {};
  };

  // look looks for one with a peer connection that is for nothing else, and
  // sends nothing: one that is given relays says nothing before they answer.
  const look = async () => {
    const pc = new RTCPeerConnection();
    setTimeout(() => pc.close(), TIME);
    pc.createDataChannel('data');
    pc.onicecandidate = read;
    await pc.setLocalDescription(await pc.createOffer());
  };

  const open = async (id, answer, servers) => {
    const at = answer.match(/^a=candidate:\S+ \d+ \S+ \d+ (\S+) \d+ typ/m);
    const c = {pc: null, dc: null, sent: 0, told: 0, opened: false, relays: [], errors: [], server: at ? at[1] : ''};
    conns.set(id, c);
    try {
      if (blind && !finds) {
        end(id, browser + ' finds no address of the device', true);
        await look();
        return;
      }
      const config = {};
      if (servers) {
        config.iceServers = JSON.parse(servers);
        config.iceTransportPolicy = 'relay';
      }
      const pc = c.pc = new RTCPeerConnection(config);
      const dc = c.dc = pc.createDataChannel('data');
      dc.binaryType = 'arraybuffer';
      dc.bufferedAmountLowThreshold = 256 * 1024;
      if (!finds) {
        if (servers) look().catch(() => {});
        setTimeout(() => {
          if (finds || !conns.has(id)) return;
          late = true;
          say({op: 'none', id, text: browser + ' has found no address of the device'});
        }, late ? TIME / 10 : TIME);
      }
      dc.onopen = () => {
        finds = c.opened = true;
        say({op: 'opened', id});
      };
      dc.onmessage = (e) => say({op: 'data', id, data: enc(e.data)});
      dc.onclose = () => end(id, '');
      dc.onbufferedamountlow = () => tell(id);
      pc.onicecandidate = (e) => {
        const k = read(e);
        if (k.type === 'relay' && !c.relays.includes(k.address)) {
          c.relays.push(k.address);
          say({op: 'note', id, text: 'a relay gave ' + family(k.address)});
        }
      };
      pc.onicecandidateerror = (e) => {
        const m = (e.url || 'a relay') + ' answered ' + e.errorCode + (e.errorText ? ' ' + e.errorText : '');
        say({op: 'note', id, text: m});
        // Only the relays' errors tell why: a relay is also asked as a
        // STUN server, and that socket's closing is no news.
        if (servers && e.url && !e.url.startsWith('turn')) return;
        if (!c.errors.includes(m) && c.errors.length < 8) c.errors.push(m);
      };
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState !== 'complete' || c.opened) return;
        if (servers && !c.relays.length) {
          end(id, why(c, 'no relay gave an address'), !finds);
          return;
        }
        setTimeout(() => check(id), 3000);
      };
      pc.oniceconnectionstatechange = () => {
        say({op: 'note', id, text: 'ICE ' + pc.iceConnectionState});
        if (pc.iceConnectionState === 'failed') end(id, why(c, 'ICE failed'));
      };
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed') end(id, why(c, 'the connection failed'));
      };
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      const mid = (offer.sdp.match(/^a=mid:(\S+)/m) || [null, '0'])[1];
      const sdp = answer.replace(/^a=mid:\S+/m, 'a=mid:' + mid).replace(/^a=group:BUNDLE \S+/m, 'a=group:BUNDLE ' + mid);
      await pc.setRemoteDescription({type: 'answer', sdp});
    } catch (e) {
      end(id, String(e), true);
    }
  };

  const send = (id, seq, data) => {
    const c = conns.get(id);
    if (!c) return;
    try {
      c.dc.send(dec(data));
    } catch (e) {
      end(id, String(e));
      return;
    }
    c.sent = seq;
    if (c.dc.bufferedAmount <= c.dc.bufferedAmountLowThreshold) tell(id);
  };

  port.onmessage = (e) => {
    const m = JSON.parse(e.data);
    switch (m.op) {
      case 'open': open(m.id, m.answer, m.servers); break;
      case 'send': send(m.id, m.seq, m.data); break;
      case 'close': {
        const c = conns.get(m.id);
        if (c) {
          conns.delete(m.id);
          try { c.pc.close(); } catch (e) {}
        }
        break;
      }
    }
  };
}
