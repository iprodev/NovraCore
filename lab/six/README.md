# A network without IPv6

What is measured here: sites that go directly, or through the tunnel, each with addresses of both kinds,
where the device's network has IPv6, where it has none, and from the one to the other.

- `linux.py DIR VERSION...`: the real program in network namespaces (root; the kernel needs IPv6). DIR holds
  `novra-VERSION`, `tunnelserver` and `zzlink` (`../move/mac/link.go.txt`). `CHROME=n` pages in Chrome of each
  site, `CHANGES=n` more changes of network. Other questions: `STRESS=n` (names and connections, and what takes
  long), `WATCH=n` (changes alone, with the packets of a page that took long), `PAGES=n` (pages in Chrome one
  after another, and the flows of datagrams they make).
- `desktop.py DIR VERSION...`: real sites on a real Windows or Mac without IPv6, by curl, Chrome, Edge and more.
  `VERSION+`: everything directly. `VERSION~`: whether names follow the network as it gets IPv6 and loses it.
- `six.yml`: both on GitHub's machines. `android.sh NAME=APK...` and `android.yml` (in the app's repository): the
  app on an emulator, whose Wi-Fi gets IPv6 and loses it, with pages in the WebView.
