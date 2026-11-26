# التشغيل — NTM Mesh 0.5.0

## Controller
- Loopback افتراضي: `127.0.0.1:8000`.
- لا تعرض Uvicorn مباشرة للإنترنت؛ reverse proxy HTTPS مع trusted host وforwarded headers sanitized.
- Admin bearer token في `.env`، لا تحطه في Git.
- `data/` يحتوي DB وMaster Key؛ backup وحفظهما منفصلًا.

## Enrollment
- Token مؤقت one-use. تأكد من اسم/عنوان الطلب، proof verified، ثم approve.
- Direct enrollment يحتاج HTTPS Controller URL.
- Notebook Dataset mailbox يحتاج Dataset Private + Controller HF token + Kaggle runtime repo-scoped HF secret + one-use token.

## Hugging Face
- Dataset private. Controller token scoped write على repo وحده.
- Notebook token منفصل read/write repo-scoped محفوظ في Notebook Secrets.
- Dataset mailbox async، قد يتأخر حسب polling/storage.
- Controller token لا يوزع على العقد.

## Remote tasks
- allowlist: system_info, collect_diagnostics, runtime_checkpoint, hash_file.
- target node لازم محدد.
- لا shell commands.
- checkpoint metadata ليس kernel snapshot.

## File Vault
- AES-GCM encryption-at-rest; SHA-256 verification; configured max size.
- Controller Admin files; Node files owner-scoped.
- نقل الملفات بين العقد مباشرة غير متوفر.

## Logs/Radar
- Radar يعرض event telemetry وpeer RTT reported وbytes/session metrics.
- ليس packet capture ولا يتتبع محتوى traffic.
- Unknown metrics لا يتم ملؤها بقيم تقديرية.

## Recovery
- Controller DB + master key ضروريين لاسترجاع CA والبيانات.
- Nodes cache آخر Dataset signed؛ إذا expired تنخفض capabilities حسب agent.
- Dataset transport يحفظ status/events/tasks أثناء عدم وصول HTTP endpoint، لكن Dataset service/permissions/network قد تؤخر recovery.
- Kaggle runtime ephemeral وقد ينتهي؛ لا ضمان استمرار الجلسة.
