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

## پنل وب

بعد از نصب، آدرس، یوزرنیم و رمز پنل یک بار چاپ می‌شود (پورت و مسیر تصادفی، مثل x-ui). بعداً با `psiphon-outbound panel` آدرس را ببینید و با `psiphon-outbound panel-password` رمز جدید بسازید.

در پنل می‌توانید:

- **هر کشور را روشن/خاموش کنید**؛ کشور خاموش اصلاً اجرا نمی‌شود و رمی مصرف نمی‌کند، ولی پورتش رزرو می‌ماند و بعد از ریبوت هم خاموش می‌ماند.
- **سلامت هر کشور** را ببینید: وضعیت سرویس، IP و کشور واقعی خروجی، تأخیر، رم، آپتایم، تعداد ری‌استارت. بررسی خودکار هر ۵ دقیقه (قابل تغییر) با یک درخواست واقعی از داخل همان پورت SOCKS انجام می‌شود.
  - 🟢 سالم · 🟠 کشور متفاوت (کار می‌کند ولی از کشور دیگری خارج می‌شود) · 🔴 قطع · 🔵 در حال اتصال · ⚪ خاموش
- **ری‌استارت خودکار**: اگر کشوری روشن ۳ بار پشت‌سرهم قطع باشد، خودش ری‌استارت می‌شود (قابل خاموش کردن در تنظیمات).
- **تست زنده**: با «تست» یا «تست همه» نوار پیشرفت، وضعیت هر کشور در حال تست (با ثانیه‌شمار)، نتیجه‌ی هر کدام به‌صورت اعلان و یک خلاصه در پایان نمایش داده می‌شود؛ همه‌چیز در بخش «فعالیت‌ها» هم ثبت می‌شود.
- **تنظیمات**: تغییر نام کاربری، رمز و مسیر (path) پنل از داخل خود پنل (با تأیید رمز فعلی)، فاصله‌ی بررسی خودکار و ری‌استارت خودکار، **تست خودکار Gemini** (با فاصله‌ی قابل تنظیم، کلید اختیاری Gemini API، و گزینه‌ی **تغییر خودکار IP** در صورت مسدود/کثیف بودن با سقف ۳ تلاش و ۱ ساعت استراحت).
- لاگ هر کشور، ری‌استارت دستی، **تغییر IP** هر کشور (پاک‌کردن کش سرور و اتصال مجدد در صورت وجود سرور دیگر)، **تست دسترسی Gemini** (بررسی وب‌اپ `gemini.google.com` و GeoIP گوگل `vXmutd`، API `generativelanguage.googleapis.com`، و تمیزی IP در سرچ/قوانین گوگل برای تشخیص `403`، کپچا و محدودیت منطقه‌ای، با فیلتر «Gemini باز» در پنل و خروجی Outbounds)، روشن/خاموش کردن همه، و گرفتن JSON اوت‌باندها برای x-ui.
- تم روشن/تیره، فونت وزیرمتن و پرچم کشورها (از خود سرور لود می‌شوند، نه از اینترنت).
- مصرف رم کل سایفون و رم سرور.

امنیت: ورود با رمز (هش pbkdf2)، قفل ۵ دقیقه‌ای بعد از ۵ رمز اشتباه، کوکی HttpOnly/SameSite، محافظت CSRF، و همه‌چیز فقط زیر مسیر مخفی. برای HTTPS مسیر سرتیفیکیت را در `/opt/psiphon-outbound/panel.json` در `cert_file` و `key_file` بگذارید (مثلاً همان سرتیفیکیت x-ui) و `systemctl restart psiphon-outbound-panel` بزنید. اگر نمی‌خواهید پنل از بیرون باز باشد، `listen` را `127.0.0.1` کنید و با تونل SSH وصل شوید.

> اگر ufw فعال است: `ufw allow <PANEL_PORT>/tcp`

## دستورها

| دستور | کار |
|---|---|
| `psiphon-outbound status` | وضعیت سرویس و پورت هر کشور |
| `psiphon-outbound test` | تست واقعی: IP و کشور خروجی هر پورت |
| `psiphon-outbound test DE` | تست یک کشور |
| `psiphon-outbound gemini [DE]` | بررسی دسترسی Gemini وب و API (تشخیص `403` و محدودیت منطقه) |
| `psiphon-outbound outbounds` | خروجی JSON برای x-ui |
| `psiphon-outbound disable FR` / `enable FR` | خاموش/روشن کردن یک کشور (`all` برای همه) |
| `psiphon-outbound panel` | آدرس پنل وب |
| `psiphon-outbound panel-password` | رمز جدید پنل |
| `psiphon-outbound add TR 40031` | اضافه کردن کشور |
| `psiphon-outbound remove FR` | حذف کشور |
| `psiphon-outbound apply` | بعد از ویرایش دستی `/opt/psiphon-outbound/countries.conf` |
| `psiphon-outbound logs DE` | لاگ یک کشور |
| `psiphon-outbound restart` / `stop` / `start` | کنترل همه |
| `psiphon-outbound rotate DE` | تغییر IP یک کشور (پاک‌کردن کش سرور و اتصال مجدد) |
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

## آپدیت

```bash
cd psiphon-outbound && git pull && sudo bash install.sh
```

کشورها، کشورهای خاموش و رمز پنل حفظ می‌شوند.

## نکات

- مصرف رم هر کشور ~۳۰–۶۰ مگ؛ کشورهای غیرضروری را حذف کنید.
- پورت HTTP داخلی سایفون غیرفعال شده و پورت `SOCKS+1000` هم در فایروال بسته است.
- مسیرها: باینری `/opt/psiphon-outbound/bin`، کانفیگ هر کشور `/opt/psiphon-outbound/instances/<CC>/config.json`.
- بررسی بسته بودن از بیرون (از یک سیستم دیگر): `nc -vz SERVER_IP 40007` باید fail شود.
