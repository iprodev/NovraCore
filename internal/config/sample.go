// SPDX-License-Identifier: AGPL-3.0-or-later

package config

// shortSample is what a short link's DEFLATE stream has for its dictionary: a text as such
// links have it (short.go), of a server with every kind of way in every form. It is part of
// the packing: with one letter of it changed, no link made before is read any more. So it
// stays as it is, and another goes with another number (shortLink).
//
// What is near its end costs a link the least. There a server's ways are in the order that
// servers have them in; before them the ways straight to one over TLS, then WARP's, and first
// what is seldom set. It holds no address, name or secret of anyone's.
const shortSample = "" +
	// What is seldom set.
	"\"/exit\":{\"type\":\"socks5\"},\"/off\":true,\"/via\":[{\"type\":\"relay\"}],\"null}" +
	"{\"/carrier\":{\"bans\":{\"\":\"\"},\"ca\":\"\",\"cover\":{\"every_ms\":,\"names\":[\"\"]},\"fanout\":2,\"itself\":{\"addr\":\"\x06\x02:53\",\"fails\":,\"names\":[\"\"],\"over\":\"udp\",\"until\":},\"pins\":[\"\x01\x20\"],\"rate_limit\":,\"resolvers\":[\"https://\x05/dns-query\",\"tls://\"],\"timeout_ms\":,\"twins\":\"always\",\"off\",\"type\":\"dns\"}," +
	"\"/wire\":{\"profile\":\"\",\"record\":\"aaaa\",\"type\":\"dns\",\"zone\":\"\"}," +
	"\"banner\":\"SSH-2.0-\",\"hop_every\":,\"mode\":\"packet-up\",\"stream-up\",\"only\":true,\"protocol\":\"\"," +
	"\"fingerprint\":\"firefox\",\"safari\",\"edge\",\"ios\",\"android\",\"randomized\"," +
	"\"hello\":{\"as\":\"decoy\",\"names\":[\"www.\",\".com\"],\"clean\":[\"\x05\"],\"ttl\":,\"split\":2,\"record\":5,\"forms\":[\"whole\",\"pieces\",\"sni\",\"ech\"],\"by\":{\"IR\":{\"\n" +
	"[\"-\",\"\x06\x02 (\n" +
	// WARP.
	"[\"warp\",\"WARP\"]\n" +
	"{\"/exit\":{\"addresses\":[\"172.16.0.2\",\"2606:4700:\"],\"device\":{\"api\":\"https://\",\"id\":\"\",\"token\":\"\"},\"dns\":[\"1.1.1.1\"],\"endpoint\":\"\x05:2408\",\"mtu\":1280,\"noise\":{\"count\":,\"delay_ms\":[,],\"first\":\"\",\"size\":[,]},\"peer_public_key\":\"\x02\x20\",\"private_key\":\"\x02\x20\",\"reserved\":[,,],\"type\":\"warp-wg\"}}\n" +
	"{\"/exit\":{\"addresses\":[\"172.16.0.2\",\"2606:4700:\"],\"connections\":,\"device\":{\"id\":\"\",\"token\":\"\"},\"ech\":\"\",\"no_sni\":true,\"endpoint\":\"\x05:443\",\"pins\":[\"\x01\x20\"],\"private_key\":\"\x02\x8a\",\"sni\":\"\",\"type\":\"warp-masque\"}}\n" +
	"\"type\":\"warp-masque-h2\"}}\n" +
	// Straight to a server over TLS.
	"{\"fingerprint\":\"chrome\",\"fragment\":false,\"name\":\".com\",\"path\":\"/\x01\x08\",\"pins\":[\"\x01\x20\"],\"server\":\"\x06\x02:2053\",\"server_key\":\"\x06\x00\",\"type\":\"xhttp\",\"user_key\":\"\x06\x01\"}\n" +
	"{\"path\":\"/\x01\x08\",\"plain\":true,\"server\":\"\x06\x02:80\",\"server_key\":\"\x06\x00\",\"type\":\"xhttp\",\"user_key\":\"\x06\x01\"}\n" +
	"{\"fragment\":false,\"name\":\".com\",\"pins\":[\"\x01\x20\"],\"server\":\"\x06\x02:443\",\"server_key\":\"\x06\x00\",\"type\":\"tls\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"fragment\":null,\"hello\":{\"as\":\"decoy\"},\"waits\":true}\n" +
	"+{\"hello\":{\"as\":\"oob\"}}\n" +
	"+{\"hello\":{\"as\":\"split\"}}\n" +
	"+{\"hello\":{\"as\":\"disorder\"}}\n" +
	"+{\"hello\":{\"as\":\"records\"}}\n" +
	"6+{\"fragment\":true}\n" +
	"+{\"fragment\":{\"delay_ms\":[5,15],\"name_only\":true,\"size\":[1,4]}}\n" +
	"+{\"first\":\"stun\",\"fragment\":null,\"http3\":true}\n" +
	"+{\"first\":\"dns\"}\n" +
	"+{\"first\":null}\n" +
	// As most servers have them.
	"[\"\x01\x20\",\"\x01\x20\",\"\x05\",\"novra-\x01\x06-\x01\x06\",\"\"]\n" +
	"{\"fingerprint\":\"chrome\",\"fragment\":false,\"host\":\"cdn..com\",\"path\":\"/\x01\x08\",\"server\":\"cdn..com:443\",\"server_key\":\"\x06\x00\",\"servers\":[\"\x05\",\"\x05\",\"\x05\",\"\x05\"],\"type\":\"cdn\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"fragment\":null,\"hello\":{\"as\":\"decoy\"}}\n" +
	"+{\"hello\":{\"as\":\"oob\"}}\n" +
	"+{\"hello\":{\"as\":\"split\"}}\n" +
	"+{\"hello\":{\"as\":\"disorder\"}}\n" +
	"+{\"hello\":{\"as\":\"records\"}}\n" +
	"6+{\"ech\":{\"cdn..com\":\"\x02\x47\"}}\n" +
	"7+{\"fragment\":true}\n" +
	"+{\"fragment\":{\"delay_ms\":[5,15],\"name_only\":true,\"size\":[1,4]}}\n" +
	"{\"dtls\":\"\x01\x20\",\"pwd\":\"\x02\x12\",\"server\":\"\x06\x02:7882\",\"server_key\":\"\x06\x00\",\"type\":\"webrtc\",\"ufrag\":\"\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"relays\":[{\"urls\":[\"turn:\x06\x02:3478?transport=udp\",\"turn:\x06\x02:3478?transport=tcp\"],\"username\":\"18\",\"credential\":\"\x02\x14\"}]}\n" +
	"{\"name\":\"www..com\",\"obfs\":\"\x01\x10\",\"pins\":[\"\x01\x20\"],\"ports\":\"20000-20100\",\"server\":\"\x06\x02:443\",\"server_key\":\"\x06\x00\",\"type\":\"quic\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"first\":\"stun\"}\n" +
	"+{\"first\":\"dns\"}\n" +
	"{\"fragment\":false,\"name\":\"www..com\",\"server\":\"\x06\x02:8443\",\"server_key\":\"\x06\x00\",\"type\":\"reality\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"fragment\":true}\n" +
	"+{\"fragment\":{\"delay_ms\":[5,15],\"name_only\":true,\"size\":[1,4]}}\n" +
	"{\"fragment\":false,\"host\":\".com\",\"path\":\"/\x01\x08\",\"server\":\".com:443\",\"server_key\":\"\x06\x00\",\"type\":\"xhttp\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"fragment\":null,\"hello\":{\"as\":\"decoy\"}}\n" +
	"+{\"hello\":{\"as\":\"oob\"}}\n" +
	"+{\"hello\":{\"as\":\"split\"}}\n" +
	"+{\"hello\":{\"as\":\"disorder\"}}\n" +
	"+{\"hello\":{\"as\":\"records\"}}\n" +
	"6+{\"ech\":{\".com\":\"\x06\x0b\"}}\n" +
	"7+{\"fragment\":true}\n" +
	"+{\"fragment\":{\"delay_ms\":[5,15],\"name_only\":true,\"size\":[1,4]}}\n" +
	"3+{\"fragment\":null,\"http3\":true}\n" +
	"+{\"ech\":null,\"first\":\"stun\"}\n" +
	"+{\"hello\":{\"as\":\"records\"}}\n" +
	"+{\"first\":\"stun\",\"hello\":null,\"http3\":true}\n" +
	"+{\"first\":\"dns\"}\n" +
	"+{\"first\":null}\n" +
	"{\"host_key\":\"\x01\x20\",\"password\":\"\x01\x10\",\"server\":\"\x06\x02:2222\",\"server_key\":\"\x06\x00\",\"type\":\"ssh\",\"user\":\"ubuntu\",\"user_key\":\"\x06\x01\"}\n" +
	"{\"secret\":\"\x01\x10\",\"server\":\"\x06\x02:\",\"server_key\":\"\x06\x00\",\"type\":\"scrambled\",\"user_key\":\"\x06\x01\"}\n" +
	"+{\"first\":\"uneven\"}\n" +
	"{\"/carrier\":{\"records\":{\"\x06\x02\":\"txt\"},\"resolvers\":[\"8.8.8.8:53\",\"1.1.1.1:53\"],\"type\":\"dns\"},\"/wire\":{\"stealth\":true,\"type\":\"dns\",\"zone\":\"t..com\"},\"server_key\":\"\x06\x00\",\"type\":\"noise-kcp\",\"user_key\":\"\x06\x01\"}"
