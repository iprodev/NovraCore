<div dir="rtl">

# Novra Core

[English](README.md) · **فارسی**

Novra شما را از شبکه‌های به‌شدت سانسورشده به اینترنت آزاد می‌رساند، در چین،
روسیه، ایران، ترکمنستان یا هر جای دیگری که اینترنت فیلتر است؛ حتی در زمان قطعی،
وقتی تنها چیزی که هنوز از کشور خارج می‌شود DNS از طریق resolverهای داخلی است.

Novra یک موتور است که چند لایه‌ی مشخص را به هر ترتیبی که شبکه اجازه بدهد روی هم
می‌چیند، خودش یک مسیر کارا پیدا می‌کند، و در طرف مقابل فقط به یک فایل اجرایی
سرور نیاز دارد.

این مخزن هسته است: موتور، هر دو سر همه‌ی پروتکل‌ها، و خط فرمان موتور. Novra سه
مخزن است:

| مخزن | چیست |
|------|------|
| **NovraCore** (همین) | موتور، کلاینت خط فرمان `novra` و سرویس آن `novrad` |
| [NovraServer](https://github.com/iprodev/NovraServer) | `novra-server`، برنامه‌ای که گرداننده‌ی سرور اجرا می‌کند |
| [Novra](https://github.com/iprodev/Novra) | اپ اندروید |

</div>

```
your apps
  └─ Novra engine
       └─ exit      WARP (MASQUE / WireGuard), own relay, or direct
          └─ session   Noise + KCP
             └─ wire      DNS queries and answers
                └─ carrier   many resolvers at once, UDP / TCP / DoT / DoH
```

<div dir="rtl">

## وضعیت

**مرحله‌های M1 و M2 — تونل DNS، مجموعه‌ی resolverها، اسکنر، resolverهای رمزشده،
ترافیکی که سخت‌تر تشخیص داده می‌شود، و UDP.** کلاینت و سرور، اتصال‌های TCP را از طریق کوئری‌های DNS که از resolverهای
معمولی عبور می‌کنند تونل می‌کنند. داده با Noise رمز می‌شود و KCP تحویل مطمئن آن را
تضمین می‌کند. به resolverها می‌شود از راه UDP، TCP، DNS over TLS یا DNS over HTTPS
وصل شد؛ دو مورد آخر با handshake یک مرورگر. کوئری‌ها بین مجموعه‌ای از resolverها پخش می‌شوند که بر اساس سرعت و افت
امتیاز می‌گیرند، و resolverهای از کار افتاده خودکار کنار گذاشته می‌شوند؛
`novra scan` هم resolverهای کارا را پیدا می‌کند. کلاینت یک پراکسی SOCKS5 برای TCP و
UDP در اختیار برنامه‌ها می‌گذارد که با رمز می‌شود آن را با دستگاه‌های دیگر شریک شد.

**مرحله‌ی M7، گام ۱ — پروتکل خود Novra.** سرور Novra مشتری دارد: هر مشتری کلید
خودش را در دست‌دادن، حجم و تاریخ پایان دارد و سرور مصرف هر کدام را می‌شمارد. سرور هم از راه
TLS روی پورت ۴۴۳ در دسترس است، که برای هر کسی بی‌کلید مثل یک وب‌سایت جواب می‌دهد، و هم از راه
DNS؛ هر مشتری یک لینک دارد که هر دو راه را در خود دارد. سرور با یک فایل تنظیمات راه می‌افتد
و با یک رابط مدیریت محلی گردانده می‌شود. Novra فقط با سرور Novra حرف می‌زند: سازگاری با dnstt
برداشته شد.

**مرحله‌ی M3 — خروج از Cloudflare WARP.** دستور `novra warp register` یک دستگاه
Cloudflare WARP می‌سازد و لینکی می‌دهد که از WARP خارج می‌شود؛ مستقیم، یا روی یک
تونل DNS. در این حالت آدرسی که دنیا می‌بیند مال Cloudflare است و سرور تونل فقط
یک تونل رمزشده می‌بیند. یک لینک و یک دستگاه از سه راه به WARP می‌رسد که به نوبت
امتحان می‌شوند: WireGuard، بعد MASQUE (یعنی HTTP/3 روی UDP 443) که پروتکل
کلاینت‌های جدید WARP است، و بعد MASQUE روی HTTP/2 (روی TCP 443) که کند است ولی
جایی که UDP رد نمی‌شود رد می‌شود. همه با جایگزین‌هایی که از روی دانسته‌ها درباره‌ی
WARP ساخته شده‌اند تست می‌شوند؛ WireGuard و MASQUE روی HTTP/3 به خود Cloudflare هم
وصل شده‌اند و بقیه هنوز آن‌جا اجرا نشده‌اند. این‌که چه چیزی کجا اجرا شده در
[دانسته‌ها درباره‌ی WARP](docs/protocols/warp.md) آمده است.

**مرحله‌ی M4 — موتور به شکل سرویس.** `novrad` پروفایل‌ها را نگه
می‌دارد، یکی را وصل می‌کند و وصل نگهش می‌دارد: بررسی می‌کند که تونل واقعاً
ترافیک می‌برد، می‌فهمد کی دیگر نمی‌برد، و دوباره وصل می‌شود. یادش می‌ماند کدام
راهِ یک پروفایل در کدام شبکه وصل شد و دفعه‌ی بعد اول همان را امتحان می‌کند؛
اگر آن راه تا سه ثانیه وصل نشد، راه بعدی هم کنارش شروع می‌شود و هر کدام زودتر
وصل شد همان می‌ماند. `novra` به آن می‌گوید چه کند. قاعده‌های مسیریابی می‌گویند چه چیزی از تونل برود،
به همان شکلی که Xray می‌نویسد و از پیکربندی Xray وارد می‌شوند: مقصدهای داخل
کشور خودتان را می‌شود مستقیم رساند تا بانک‌ها و سرویس‌های دولتی کار کنند، و
بعضی مقصدها را رد کرد. روی لینوکس و با root، یک tunnel device ترافیک
کل سیستم را می‌گیرد، همراه با DNS. `novra speed` سرعت اتصال را از داخل تونل
می‌سنجد، و برای WARP روی MASQUE، `novra faster` دنبال راه سریع‌تری به endpoint
می‌گردد و به آن می‌رود.

**مرحله‌ی M5 — اپ اندروید.** همان موتور با یک صفحه، که روی بسته‌ی `mobile` همین
مخزن ساخته شده. جایش [Novra](https://github.com/iprodev/Novra) است.

**مرحله‌ی M6، در جریان — روترها.** روی OpenWrt یک دستور کلاینت را به شکل
سرویس برای خود روتر و همه‌ی دستگاه‌های پشتش نصب می‌کند (پایین‌تر).
[نقشه‌ی راه](docs/ARCHITECTURE.md#19-roadmap) را ببینید.

## دانلود

هر نسخه در
[صفحه‌ی Releases](https://github.com/iprodev/NovraCore/releases) فایل‌های
اجرایی آماده‌ی `novra` و `novrad` را برای لینوکس (از جمله روترهای MIPS)، ویندوز، macOS و اندروید دارد و
hash‌های SHA-256 آن‌ها در `sha256sums.txt` است. روی گوشی، فایل اندروید در
[Termux](https://termux.dev) اجرا می‌شود:

</div>

```sh
curl -LO https://github.com/iprodev/NovraCore/releases/latest/download/novra-android-arm64
chmod +x novra-android-arm64
./novra-android-arm64 connect 'novra://…'
```

<div dir="rtl">

اپ در [Novra](https://github.com/iprodev/Novra/releases/latest) است و `novra-server` در
[NovraServer](https://github.com/iprodev/NovraServer/releases/latest).

## شروع سریع

**سرور و لینک.** سر دیگر تونل `novra-server` است، روی ماشینی بیرون از شبکه‌ی
سانسورشده: [NovraServer](https://github.com/iprodev/NovraServer/blob/main/README.fa.md) می‌گوید چطور اجرایش کنید و
لینک `novra://` کلاینت‌ها را چطور بسازید. لینک Cloudflare WARP سرور خودتان را
نمی‌خواهد؛ پایین‌تر آمده.

**کلاینت.** با لینک وصل شوید و برنامه‌ها را روی پراکسی SOCKS5 در
`127.0.0.1:1080` تنظیم کنید:

</div>

```sh
novra connect 'novra://…'
```

<div dir="rtl">

برای شریک شدن تونل با دستگاه‌های دیگر شبکه، مثلاً لپ‌تاپی که به hotspot گوشی وصل
است، روی یک آدرس شبکه گوش بدهید و رمز بگذارید:

</div>

```sh
novra connect -listen 0.0.0.0:1080 -auth USER:PASSWORD 'novra://…'
```

<div dir="rtl">

**خروج از Cloudflare WARP.** یک بار دستگاه ثبت کنید و لینکی را که چاپ می‌شود نگه
دارید. این لینک کلیدهای دستگاه را دارد و فقط مال شماست:

</div>

```sh
novra warp register                      # WARP مستقیم از همین شبکه
novra warp register -masque              # همان، ولی اول MASQUE و بعد WireGuard
novra warp register -over 'novra://…'    # WARP روی یک تونل DNS
novra connect 'novra://…لینک تازه…'
```

<div dir="rtl">

لینک با یک دستگاه از سه راه به WARP می‌رسد: WireGuard، ‏MASQUE و MASQUE روی
HTTP/2؛ و `novra connect` به همین ترتیب، یکی‌یکی، امتحانشان می‌کند تا یکی
وصل شود. این سه روی شبکه شکل متفاوتی دارند (WireGuard روی پورت‌های UDP
خودش، MASQUE به شکل QUIC روی UDP 443 و MASQUE روی HTTP/2 به شکل TLS روی TCP
443)؛ پس جایی که یکی بسته است
شاید دیگری رد شود. Cloudflare هر دستگاه را در هر لحظه فقط با یک کلید می‌شناسد،
کلید WireGuard یا کلید MASQUE؛ رفتن از یکی به دیگری یک درخواست به API خود WARP است
که Novra هر وقت لازم شد خودش می‌فرستد. اگر لینکی وصل نشد، `novra connect -v`
می‌گوید endpoint چه کرده است.

در شبکه‌ای که تونل اولِ لینک هیچ‌وقت وصل نمی‌شود، هر بار باید صبر کنید تا آن
شکست بخورد. تونلی را که کار می‌کند جلو بیندازید:

</div>

```sh
novra warp prefer masque 'novra://…لینک WARP شما…'      # یا wireguard یا masque-h2
```

<div dir="rtl">

اگر endpoint داخل لینک بسته باشد، `novra warp scan` آن‌هایی را که جواب می‌دهند
پیدا می‌کند و با `-set` لینک را دوباره با سریع‌ترینشان چاپ می‌کند. اسکن برای
تونلی است که لینک اول امتحان می‌کند؛ با `-wireguard` یا `-masque` می‌شود دیگری
را خواست:

</div>

```sh
novra warp scan -set 'novra://…لینک WARP شما…'
```

<div dir="rtl">

**پیدا کردن resolverهای کارا.** resolverهای پیشنهادی را در یک فایل بنویسید، در هر
خط یک یا چند مورد (هر کدام از شکل‌های پایین، یا بازه‌ی CIDR مثل `192.0.2.0/24` و
`tcp://192.0.2.0/24`)، و بگذارید `novra scan` آن‌ها را با سرور شما امتحان کند. با `-top`، لینک شما را دوباره با سریع‌ترین‌ها چاپ می‌کند:

</div>

```sh
novra scan -link 'novra://…' -top 10 resolvers.txt
```

<div dir="rtl">

به هر resolver از چهار راه می‌شود وصل شد:

| resolver                                  | راه اتصال                  |
|-------------------------------------------|----------------------------|
| `192.0.2.1`                               | UDP                        |
| `tcp://192.0.2.1`                         | TCP                        |
| `tls://192.0.2.1`                         | DNS over TLS               |
| `tls://dns.example#192.0.2.1`             | DNS over TLS با نام        |
| `https://192.0.2.1/dns-query`             | DNS over HTTPS             |
| `https://dns.example/dns-query#192.0.2.1` | DNS over HTTPS با نام      |


اگر resolver را با نام می‌دهید، IP آن را هم بعد از `#` بنویسید: Novra هیچ‌وقت نام
resolver را از سیستم نمی‌پرسد، چون جواب ممکن است جعلی باشد.

**تنظیم پروفایل.** هر لینک یک پروفایل دارد که می‌شود آن را خواند و عوض کرد
(`novra link decode`، ویرایش، `novra link encode`): اینکه resolverهای TLS و
HTTPS، handshake کدام مرورگر را ببینند (`fingerprint`، پیش‌فرض Chrome)، سقف
تعداد کوئری در ثانیه به هر resolver (`rate_limit`)، و lookupهای معمولی که در
فاصله‌های تصادفی لابه‌لای ترافیک فرستاده می‌شوند (`cover`).
[معماری](docs/ARCHITECTURE.md#62-dns) را ببینید.

**نگه داشتن پروفایل، و اجرا به شکل سرویس.** لینک را می‌شود با یک نام نگه داشت و
با همان نام وصل شد:

</div>

```sh
novra profile add 'novra://…'       # نامی را که گرفت چاپ می‌کند، مثلاً warp
novra connect warp                  # در همین ترمینال، تا وقتی متوقف شود
```

<div dir="rtl">

یا بگذارید `novrad` اتصال را نگه دارد و از هر جا به آن بگویید چه کند:

</div>

```sh
novrad &                            # موتور؛ با بسته شدن ترمینال می‌ماند
novra up warp                       # وصل کن و صبر کن تا وصل شود
novra status
novra log                           # ببین چه می‌کند
novra down
novra settings set connect_on_start warp   # با شروع novrad وصل شو
```

<div dir="rtl">

در هر دو حالت اتصال زیر نظر است: وقتی تونل دیگر ترافیک نبرد دوباره ساخته
می‌شود، و راهی که وصل شد دفعه‌ی بعد در همان شبکه اول امتحان می‌شود. `novra
settings` نشان می‌دهد چه چیزهایی قابل تنظیم است.

**چه چیزی از تونل می‌رود.** همه‌چیز، مگر اینکه قاعده‌های مسیریابی چیز دیگری
بگویند. برای اینکه مقصدهای داخل کشورتان (بانک‌ها و سرویس‌های دولتی از خارج جواب
نمی‌دهند) و شبکه‌ی محلی مستقیم بروند، کشور را با کدش بگویید: `ir`، `cn`، `ru`،
`tr` یا هر کشور دیگر:

</div>

```sh
novra settings set routing.direct ir,private
novra route example.ir example.com 192.168.1.1   # قاعده‌ها با این‌ها چه می‌کنند
```

<div dir="rtl">

فهرست هر کشور نشانی‌های ثبت‌شده در آن، نام‌های زیر دامنه‌های سطح‌بالای آن، و
برای ایران و چین و روسیه نام سایت‌هایشان زیر دامنه‌های دیگر را از فهرست‌های
v2fly دارد؛ `private` همین دستگاه و شبکه‌ی محلی را. قاعده‌ها به شکل Xray نوشته
می‌شوند — `geosite:category-ir`، `geoip:ir`، `domain:example.com`، `keyword:`،
`regexp:`، `ext:file.dat:tag` — و می‌توانند با پورت و با پروتکل (`bittorrent`،
`quic`، `tls`، `http`) انتخاب کنند و چیزی را از پروفایل دیگری بفرستند
([مسیریاب](docs/ARCHITECTURE.md#53-router)). پیکربندی Xray که دارید مسیریابی‌اش
را با خودش می‌آورد:

</div>

```sh
novra route import config.json            # Novra از آن چه می‌سازد، و چه چیزی را نمی‌تواند
novra route import -apply -outbound proxy=warp config.json
novra geo update                          # فهرست‌های تازه‌تر geosite و geoip، از داخل تونل
```

<div dir="rtl">

فهرست‌های geosite و geoip همراه برنامه‌اند؛ `novra geo update` تازه‌ترشان را
(از v2fly، یا از جایی که `routing.geo` می‌گوید) می‌گیرد. قاعده‌ها از اتصال بعدی
اثر می‌کنند. برنامه‌ای که به پروکسی نام می‌دهد (`socks5h://`، یا «proxy DNS» در
مرورگر) با نام مسیریابی می‌شود و برنامه‌ای که نشانی می‌دهد با نشانی: Novra برای
تصمیم گرفتن چیزی را resolve نمی‌کند، مگر `routing.domain_strategy` بخواهد، و
آن هم از داخل تونل.

**کل سیستم، نه یک برنامه** (لینوکس، با root). با tunnel device ترافیک همه‌ی
برنامه‌ها بدون تنظیم پروکسی از تونل می‌رود، و همه‌ی پرس‌وجوهای DNS هم:

</div>

```sh
novra settings set tun.enabled true
sudo novra connect warp             # یا: sudo novrad
```

<div dir="rtl">

شبکه‌ی محلی در دسترس می‌ماند، قاعده‌های مسیریابی مثل حالت پروکسی اعمال
می‌شوند، و با توقف، مسیریابی سیستم به حال اول برمی‌گردد. نام‌ها از داخل تونل
resolve می‌شوند (`tun.dns`)، جز آن‌هایی که قاعده‌ها مستقیم می‌فرستند. روی
اندروید این کار [اپ](https://github.com/iprodev/Novra) می‌خواهد: برنامه‌ای که از Termux اجرا
شود اجازه‌ی باز کردن device ندارد.

**سرویس سیستم** (لینوکس، با systemd). `novrad` می‌تواند سرویس خود سیستم باشد و
کاربرها از برنامه‌های خودشان کنترلش کنند: با `-socket-group novra` به root و
اعضای آن گروه جواب می‌دهد (و از خود سیستم می‌پرسد چه کسی پشت اتصال است)، و `novra`
وقتی کاربرش موتوری از خودش ندارد سراغ همین می‌رود. [packaging/linux](packaging/linux/README.md)
فایل سرویس و گروه را دارد؛ [بسته‌های لینوکسی اپ](https://github.com/iprodev/Novra/blob/main/docs/linux.md)
آن‌ها را همراه اپ نصب می‌کنند.

**روتر** (OpenWrt نسخه‌ی ۲۳.۰۵ یا بعدتر). یک دستور روی روتر، با root، خود
روتر و همه‌ی دستگاه‌های پشتش را از تونل می‌برد؛ روی دستگاه‌ها نه چیزی نصب
می‌شود و نه چیزی تنظیم:

</div>

```sh
wget -O- https://github.com/iprodev/NovraCore/releases/latest/download/install-openwrt.sh | sh -s -- 'novra://…'
```

<div dir="rtl">

برنامه‌ی مناسب پردازنده‌ی روتر را می‌گیرد و درستی‌اش را بررسی می‌کند، اگر
firmware درایور TUN (`kmod-tun`) را نداشته باشد آن را از بسته‌های OpenWrt
اضافه می‌کند، و سرویسی نصب می‌کند که با روشن شدن روتر شروع می‌شود، همراه با
یک zone در فایروال برای تونل که LAN به آن راه دارد. پروفایل‌ها و تنظیم‌ها در
`/etc/novra` می‌مانند، و ارتقای firmware نگهشان می‌دارد. تنظیم‌ها را همان اول
می‌شود داد، مثلاً `-set routing.direct=iran` تا ایران مستقیم برود (v0.23.0 فقط همین فهرست را دارد)؛ `novra status`
و `logread -e novra` می‌گویند اوضاع چطور است. اگر دوباره با لینک دیگری اجرا شود
پروفایل را عوض می‌کند؛ `-uninstall` همه را برمی‌دارد (`-purge` پروفایل‌ها را
هم).

اگر روتر به GitHub نمی‌رسد، نصب‌کننده و برنامه‌ی پردازنده‌اش
(`novra-linux-arm64`، `-arm`، `-mipsle`، `-mips` یا `-amd64`) و در صورت نیاز
بسته‌ی `kmod-tun` همان firmware را رویش کپی کنید و
`sh install-openwrt.sh -binary FILE -kmod FILE 'novra://…'` را اجرا کنید. برنامه
حدود ۱۷ مگابایت از حافظه‌ی flash می‌گیرد؛ اگر جا کمتر باشد فشرده (حدود ۶
مگابایت) نگه داشته می‌شود و هر بار در حافظه باز می‌شود، که آن‌جا ۱۶ مگابایت
دیگر جا می‌گیرد. در حال کار حدود ۱۶ مگابایت RAM مصرف می‌کند. روترهای ARMv5 و ARMv6 پشتیبانی نمی‌شوند. اتصال‌هایی
که از اینترنت به روتر یا LAN می‌آیند (port forward، سرور VPN روی روتر) تا وقتی
وصل است کار نمی‌کنند: پاسخ‌هایشان به تونل می‌رود.

## مستندات

- [معماری](docs/ARCHITECTURE.md): Novra چطور ساخته می‌شود و چرا.
- [API کنترل](docs/control-api.md): یک برنامه چطور `novrad` را هدایت می‌کند.
- [دانسته‌ها درباره‌ی WARP](docs/protocols/warp.md).
- [Novra برای اندروید](https://github.com/iprodev/Novra/blob/main/docs/android.md): اپ، در مخزن خودش.

## ساخت

به Go نیاز دارد (نسخه در [`go.mod`](go.mod)). به هیچ ابزار C نیازی نیست.

</div>

```sh
make            # checks, tests, and a build into ./bin
make race       # tests with the race detector
make fuzz       # fuzz the link, DNS and resolver-address parsers
make cross      # static binaries for every release target into ./dist
make test-root  # as root: the tunnel device on a real kernel
```

<div dir="rtl">

برنامه‌های دیگر روی همین مخزن ساخته می‌شوند، به شکل ماژول Go با نام
`github.com/iprodev/novracore`. سه بسته‌اش را می‌توانند import کنند: `server` (سمت
سرور تونل، که `novra-server` یک خط فرمان رویش می‌گذارد)، `cli`، و `mobile` (موتور
آن‌طور که یک اپ دارد، که gomobile برای اندروید bind می‌کند؛ `make bind` همین‌جا
bindش می‌کند و Android NDK می‌خواهد). بقیه داخلی است؛
[معماری](docs/ARCHITECTURE.md#15-repositories-and-layout) بیشتر می‌گوید.

## پلتفرم‌ها

اندروید، ویندوز، macOS، لینوکس و OpenWrt (از جمله روترهای MIPS). موتور و سرور با
Go نوشته می‌شوند، رابط کاربری با Flutter، و اندروید فقط یک لایه‌ی نازک Kotlin برای
`VpnService` دارد.

## مجوز

Copyright © 2026 The Novra Authors.

Novra نرم‌افزار آزاد است و تحت [مجوز GNU Affero General Public License نسخه‌ی ۳ یا
بالاتر](LICENSE) منتشر می‌شود. استفاده، بررسی، تغییر و اشتراک آن آزاد است. اگر آن را
منتشر کنید، یا نسخه‌ی تغییریافته‌ای را اجرا کنید که دیگران از طریق شبکه از آن استفاده
می‌کنند (مثلاً یک `novra-server` تغییریافته)، باید کد منبع نسخه‌ی خودتان را با همین
مجوز در اختیار آن‌ها بگذارید.

</div>
