# psiphon-outbound

برای هر کشور سایفون یک پروسه‌ی جدا اجرا می‌شود و هر کدام یک پورت SOCKS5 روی `127.0.0.1` می‌دهد تا در پنل x-ui / 3x-ui به‌عنوان Outbound اضافه شود.

- هر کشور = یک پورت (پیش‌فرض: AT=40001 … US=40030، در `countries.conf`)
- فقط روی loopback گوش می‌دهد + فایروال iptables هر اتصال غیر از `lo` به این پورت‌ها را drop می‌کند ← **از بیرون سرور قابل دسترسی نیست**
- هر کشور یک سرویس systemd جدا (`psiphon-outbound@DE`) با کاربر محدود `psiphon` و Restart خودکار

## نصب

```bash
git clone https://github.com/samaelleo/psiphon-outbound.git
cd psiphon-outbound
sudo bash install.sh
```

نصب‌کننده باینری `psiphon-tunnel-core` و کانفیگ پایه‌ی سایفون را دانلود و اعتبارسنجی می‌کند.
اگر سرور به GitHub دسترسی ندارد، این دو فایل را کنار `install.sh` بگذارید:

- `psiphon-tunnel-core` — باینری لینوکس
- `base.config.json` — کانفیگ کلاینت سایفون (باید `PropagationChannelId`، `SponsorId` و `RemoteServerListSignaturePublicKey` داشته باشد)

یا آدرس مستقیم بدهید: `sudo BIN_URL=... CONFIG_URL=... bash install.sh`

## دستورها

| دستور | کار |
|---|---|
| `psiphon-outbound status` | وضعیت سرویس و پورت هر کشور |
| `psiphon-outbound test` | تست واقعی: IP و کشور خروجی هر پورت |
| `psiphon-outbound test DE` | تست یک کشور |
| `psiphon-outbound outbounds` | خروجی JSON برای x-ui |
| `psiphon-outbound add TR 40031` | اضافه کردن کشور |
| `psiphon-outbound remove FR` | حذف کشور |
| `psiphon-outbound apply` | بعد از ویرایش دستی `/opt/psiphon-outbound/countries.conf` |
| `psiphon-outbound logs DE` | لاگ یک کشور |
| `psiphon-outbound restart` / `stop` / `start` | کنترل همه |
| `psiphon-outbound uninstall` | حذف کامل |

اتصال اولیه هر کشور ۳۰ تا ۹۰ ثانیه طول می‌کشد. اگر سایفون در کشوری سرور نداشته باشد، `test` آن را `DOWN` نشان می‌دهد؛ آن خط را از `countries.conf` حذف کنید.

## اضافه کردن به x-ui / 3x-ui

1. `psiphon-outbound outbounds` را اجرا کنید (در `/opt/psiphon-outbound/xui-outbounds.json` هم ذخیره می‌شود). خروجی مثل این است:

```json
[
  {
    "tag": "psiphon-DE",
    "protocol": "socks",
    "settings": { "servers": [ { "address": "127.0.0.1", "port": 40007 } ] }
  }
]
```

2. در پنل: **Xray Configs → Outbounds**، یا با دکمه Add Outbound (پروتکل socks، آدرس `127.0.0.1`، پورت کشور) یا در حالت Advanced آیتم‌ها را داخل آرایه‌ی `outbounds` پیست کنید.
3. در **Routing** قانون بگذارید، مثلاً هر اینباند به یک کشور:

```json
{ "type": "field", "inboundTag": ["inbound-2083"], "outboundTag": "psiphon-DE" }
```

یا بر اساس ایمیل کاربر: `"user": ["user1@x"]`.

4. Save و Restart Xray.

> اگر x-ui داخل Docker است حتماً `network_mode: host` باشد، وگرنه `127.0.0.1` داخل کانتینر به سرور نمی‌رسد.

## نکات

- مصرف رم هر کشور ~۳۰–۶۰ مگ؛ کشورهای غیرضروری را حذف کنید.
- پورت HTTP داخلی سایفون غیرفعال شده و پورت `SOCKS+1000` هم در فایروال بسته است.
- مسیرها: باینری `/opt/psiphon-outbound/bin`، کانفیگ هر کشور `/opt/psiphon-outbound/instances/<CC>/config.json`.
- بررسی بسته بودن از بیرون (از یک سیستم دیگر): `nc -vz SERVER_IP 40007` باید fail شود.
