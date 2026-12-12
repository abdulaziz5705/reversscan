# Railway'da AMAS'ni ishga tushirish

Toʻliq ishlab turgan tizim 4 ta Railway komponentidan iborat:

| Komponent | Nima bu | Railway'da qanday |
|-----------|---------|-------------------|
| **web** | Django ilovasi | GitHub repo'dan service |
| **worker-analysis** | Celery worker + JADX | GitHub repo'dan service (boshqa start command) |
| **PostgreSQL** | Maʼlumotlar bazasi | Managed plugin |
| **Redis** | Celery broker | Managed plugin |

Agar `worker-analysis`'ni yoqmasangiz, `CELERY_TASK_ALWAYS_EAGER=True` oʻrnating — scanlar web request ichida bajariladi (~15-20s).

---

## 1-bosqich — Railway loyihani yaratish

1. [railway.com/new](https://railway.com/new) → **Deploy from GitHub repo**
2. `abdulaziz5705/reversscan` ni tanlang
3. Railway `railway.toml` ni avtomatik oʻqiydi va `web` service'ni yaratadi

## 2-bosqich — Plugin xizmatlarini qoʻshish

**New** → **Database** tugmasidan ketma-ket:

- **Add PostgreSQL** → avtomatik `DATABASE_URL` env'ga qoʻshiladi
- **Add Redis** → avtomatik `REDIS_URL` env'ga qoʻshiladi

## 3-bosqich — web service uchun env sozlash

`web` service → **Variables** → quyidagilarni qoʻshing:

| Kalit | Qiymat |
|-------|--------|
| `SECRET_KEY` | 50 ta tasodifiy belgi (`python -c "import secrets; print(secrets.token_urlsafe(50))"`) |
| `DEBUG` | `0` |
| `DJANGO_SETTINGS_MODULE` | `config.settings.production` |
| `ALLOWED_HOSTS` | `*.up.railway.app,yourdomain.com` |
| `CSRF_TRUSTED_ORIGINS` | `https://*.up.railway.app,https://yourdomain.com` |
| `AI_PROVIDER` | `null` (yoki `anthropic` + `ANTHROPIC_API_KEY`) |
| `MAX_UPLOAD_MB` | `50` |

`DATABASE_URL` va `REDIS_URL` Railway tomonidan avtomatik oʻrnatiladi — qoʻlda qoʻshmang.

## 4-bosqich — worker-analysis service yaratish

**New** → **GitHub Repo** → oʻsha repository → yangi service.

Settings → **Deploy**:

- **Build Command**: `(bo'sh)`  
- **Start Command**: `/app/compose/django/entrypoint.sh /app/compose/django/start-worker.sh analysis`
- **Dockerfile Path**: `compose/django/Dockerfile`
- **Dockerfile Target**: `analyzer` (JRE + JADX bilan)

Variables:
- `web` dan **hamma env**'larni koʻchiring (yoki shared variables ishlating)
- `DATABASE_URL`, `REDIS_URL` — Railway Reference'i orqali ulang (`${{Postgres.DATABASE_URL}}`)

## 5-bosqich — Domen va deploy

1. `web` service → **Settings** → **Networking** → **Generate Domain**
2. Avtomatik `*.up.railway.app` domen chiqadi
3. Shu domenni `ALLOWED_HOSTS` va `CSRF_TRUSTED_ORIGINS`'ga qoʻshing
4. Deploy tugmasini bosing yoki `git push` qiling

## 6-bosqich — Volume qoʻshish (APK fayllarni saqlash)

Default holda APK fayllar konteyner ichida saqlanadi va har qayta deploy'da yoʻqoladi. Doimiy saqlash uchun:

1. `web` service → **Settings** → **Volumes** → **New Volume**
2. **Mount Path**: `/app/var`
3. **Size**: 1-5 GB (demo uchun)

`worker-analysis` ham oʻsha volume'ga ulanishi kerak (bitta volume ikki service'da bir vaqtda ulanmaydi — Railway Volume hali shared mount qoʻllab-quvvatlamaydi).

**Vaqtincha yechim:** EAGER mode'da ishlang (worker service kerak emas), bitta web service va bitta volume.

---

## Tekshirish

Deploy tugagach:

1. `https://<your-service>.up.railway.app/healthz` → `ok` chiqishi kerak
2. Bosh sahifaga kiring, APK yuklang
3. Scan tugagach hisobot koʻrinishi kerak

## Narx taxmini

| Komponent | Oylik taxmin |
|-----------|-------------|
| web (0.5 vCPU, 512MB) | ~$3-5 |
| worker-analysis (1 vCPU, 1GB, JADX uchun) | ~$5-10 |
| PostgreSQL | ~$3-5 |
| Redis | ~$2-3 |
| Volume 5GB | ~$0.75 |
| **Jami** | **~$15-25/oy** |

EAGER mode'da `worker-analysis` kerak emas — ~$10/oy tejaydi.

## Muammolarni bartaraf etish

**«Application failed to respond»**: `ALLOWED_HOSTS` xato. Service URL'ni qoʻshing.

**«CSRF verification failed»**: `CSRF_TRUSTED_ORIGINS`'ga `https://` bilan birga qoʻshing.

**«static files 404»**: `start-web.sh` da `collectstatic` ishga tushgan boʻlishi kerak — logga qarang.

**«Celery task not processing»**: Yoki Redis ishlamayapti, yoki worker service ishga tushmagan. `CELERY_TASK_ALWAYS_EAGER=True` qilib sinab koʻring.

**JADX decompilation failed**: web service `runtime` target'da — JADX yoʻq. Worker-analysis ishga tushiring, yoki UI'da dekompilyatsiyani oʻchirib qoʻying (default off).
