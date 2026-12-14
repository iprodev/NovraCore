// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The script of the page the host's WebView loads: it opens the data
// channels the app asks for, each with a peer connection of its own, and
// tells what comes. The app and the page speak JSON over a port:
//
//   app to page: {op: "open", id, answer, servers}, {op: "send", id, seq,
//                data}, {op: "close", id}
//   page to app: {op: "opened", id}, {op: "data", id, data}, {op: "sent",
//                id, seq}, {op: "closed", id, failure}
//
// data is base64. "sent" tells that the channel's buffer is low with
// message seq in it: the app sends no more than a window ahead of that.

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

  const end = (id, failure) => {
    const c = conns.get(id);
    if (!c) return;
    conns.delete(id);
    try { c.pc.close(); } catch (e) {}
    say({op: 'closed', id, failure});
  };
  const tell = (id) => {
    const c = conns.get(id);
    if (c && c.sent > c.told) {
      c.told = c.sent;
      say({op: 'sent', id, seq: c.sent});
    }
  };

  const open = async (id, answer, servers) => {
    try {
      const config = {};
      if (servers) {
        config.iceServers = JSON.parse(servers);
        config.iceTransportPolicy = 'relay';
      }
      const pc = new RTCPeerConnection(config);
      const dc = pc.createDataChannel('data');
      dc.binaryType = 'arraybuffer';
      dc.bufferedAmountLowThreshold = 256 * 1024;
      const c = {pc, dc, sent: 0, told: 0};
      conns.set(id, c);
      dc.onopen = () => say({op: 'opened', id});
      dc.onmessage = (e) => say({op: 'data', id, data: enc(e.data)});
      dc.onclose = () => end(id, '');
      dc.onbufferedamountlow = () => tell(id);
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed') end(id, 'the connection failed');
      };
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      const mid = (offer.sdp.match(/^a=mid:(\S+)/m) || [null, '0'])[1];
      const sdp = answer.replace(/^a=mid:\S+/m, 'a=mid:' + mid).replace(/^a=group:BUNDLE \S+/m, 'a=group:BUNDLE ' + mid);
      await pc.setRemoteDescription({type: 'answer', sdp});
    } catch (e) {
      end(id, String(e));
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
