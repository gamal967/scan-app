# Scan App REST API

واجهة REST مبنية بـ Node.js وExpress لاستقبال نتائج فحوصات AWS وEKS، وتشغيل فحوصات صور Docker ومستودعات Git العامة ونطاقات HTTPS. تُحفظ بيانات الفحوصات في MongoDB، ويمكن متابعة نتيجة الطلب عبر معرّف المهمة.

> **تنبيه للنشر:** لا تحتوي الواجهة حاليًا على تسجيل دخول أو صلاحيات للمستخدمين، وCORS مفعّل لكل المصادر. لا تعرض الخدمة على الإنترنت كما هي؛ أضف المصادقة وتحديد معدل الطلبات وضوابط النشر المناسبة أولًا. فحوصات URL وGit تشغّل أدوات خارجية وتستهلك وقتًا وموارد.

## المزايا

- استقبال نتائج AWS وEKS المقدمة من العميل وحفظها كبيانات فحص.
- فحص صور الحاويات باستخدام Trivy أو Grype.
- فحص مستودعات Git العامة باستخدام Trivy، بما يشمل الثغرات والإعدادات الخاطئة والأسرار المكتشفة داخل المستودع.
- فحص نطاق HTTPS باستخدام testssl.sh.
- إرسال أكثر من نوع فحص في طلب واحد، ثم متابعة المهمة ونتائجها.
- تحقق من المدخلات، وفحص لعناوين المستودعات والنطاقات لتقييدها بالعناوين العامة.
- حذف بيانات الفحوصات والمهام تلقائيًا بعد نحو ساعة عبر فهارس TTL في MongoDB.

## التقنيات والمتطلبات

- Node.js 22 موصى به. يستخدم المشروع `process.loadEnvFile()` المتاح في Node.js 20.6 وما بعده.
- npm.
- MongoDB محلي أو MongoDB Atlas.
- لفحوصات Docker وGit وURL عند التشغيل مباشرة على الجهاز: أدوات `trivy` و`grype` و`testssl.sh` المناسبة لنوع الفحص.
- Docker اختياري. صورة المشروع تثبّت أدوات الفحص اللازمة داخلها.

## الإعداد والتشغيل محليًا

```bash
git clone <repository-url>
cd <repository-directory>
npm ci
cp .env.example .env
```

عدّل `.env` وضع رابط MongoDB المناسب. بعد ذلك شغّل الخادم:

```bash
npm start
```

للتطوير مع إعادة التشغيل عند تغيّر الملفات:

```bash
npm run dev
```

يبدأ الخادم الاستماع بعد نجاح الاتصال بقاعدة البيانات وإنشاء الفهارس. إذا لم يكن `MONGODB_URI` مضبوطًا أو تعذّر الاتصال، يتوقف التطبيق برسالة خطأ.

## متغيرات البيئة

| المتغير | مطلوب | القيمة الافتراضية / الاستخدام |
| --- | --- | --- |
| `MONGODB_URI` | نعم | رابط اتصال MongoDB. لا تضع بيانات اعتماد حقيقية في Git. |
| `PORT` | لا | `8080`، منفذ HTTP الذي يستمع إليه الخادم. |
| `DOCKER_SCAN_TIMEOUT_MS` | لا | مهلة فحص صورة Docker بالميلي ثانية؛ الافتراضي 30 دقيقة. |
| `REPOSITORY_SCAN_TIMEOUT_MS` | لا | مهلة فحص المستودع بالميلي ثانية؛ الافتراضي 30 دقيقة. |
| `URL_SCAN_TIMEOUT_MS` | لا | مهلة فحص URL بالميلي ثانية؛ الافتراضي 30 دقيقة. |
| `TESTSSL_BIN` | لا | مسار مخصص لملف testssl.sh التنفيذي عند تشغيل المشروع خارج Docker. |
| `TRIVY_CACHE_DIR` | لا | مسار ذاكرة Trivy المؤقتة؛ الافتراضي `/tmp/trivy-cache` لفحص المستودعات. |
| `GRYPE_DB_CACHE_DIR` | لا | مسار قاعدة Grype المؤقتة؛ الصورة تضبطه إلى `/tmp/grype-cache`. |

ملف `.env.example` يحتوي إعدادًا محليًا توضيحيًا فقط. انسخه إلى `.env` وأضف إعدادك المحلي هناك. ملفات `.env` مستثناة من Git.

## التشغيل باستخدام Docker

يبني Dockerfile صورة Node.js تتضمن testssl.sh وTrivy وGrype، ويشغّل التطبيق بمستخدم `node` بدل root.

```bash
docker build -t scan-app .
docker run --rm -p 8080:8080 \
  -e MONGODB_URI='mongodb://host.docker.internal:27017/aws_scans' \
  -e PORT=8080 \
  scan-app
```

استبدل رابط MongoDB بما يناسب بيئتك. على Linux قد تحتاج إعداد عنوان المضيف أو شبكة Docker بطريقة مختلفة للوصول إلى MongoDB الموجود على الجهاز.

## واجهة API

جميع الطلبات والردود تستخدم JSON. الخادم يزيل المسافات الزائدة من قيم النصوص في جسم الطلب. عنوان الأساس في الأمثلة هو `http://localhost:8080`.

### فحص صحة الخدمة

```http
GET /health
```

مثال رد:

```json
{
  "ok": true,
  "database": "connected"
}
```

قيمة `database` تكون `connected` أو `disconnected`.

### إنشاء فحص أو مهمة فحوصات

```http
POST /post/scan
Content-Type: application/json
```

يجب إرسال نوع واحد على الأقل من `aws` أو `eks` أو `docker` أو `repository` أو `url`. يمكن جمع أكثر من نوع في نفس الجسم؛ عندها تُنشأ مهمة واحدة تحتوي على عدة فحوصات.

مثال طلب يجمع بيانات AWS وفحص صورة Docker:

```json
{
  "aws": {
    "accountId": "123456789012",
    "scanId": "aws-scan-001",
    "status": "completed",
    "findings": [
      {
        "id": "finding-001",
        "title": "S3 bucket allows public access",
        "severity": "high",
        "service": "S3",
        "ruleId": "S3_PUBLIC_ACCESS",
        "status": "active"
      }
    ]
  },
  "docker": {
    "image": "nginx:1.27",
    "tool": "trivy"
  }
}
```

أنواع الفحص وحقولها:

| الحقل | الحقول المطلوبة | التفاصيل |
| --- | --- | --- |
| `aws` | `accountId`, `scanId`, `findings` | `accountId` من 12 رقمًا. `status` اختياري: `pending`, `running`, `completed`, `failed`، والافتراضي `completed`. هذا المسار يحفظ النتائج التي يرسلها العميل؛ لا يتصل بخدمات AWS لإجراء فحص فعلي. |
| `eks` | `clusterArn`, `scanId`, `findings` | يجب أن يكون `clusterArn` بصيغة ARN لمجموعة EKS. `status` اختياري بالقيم نفسها أعلاه. هذا المسار يحفظ نتائج يرسلها العميل؛ لا يتصل بـ Kubernetes أو AWS لإجراء فحص فعلي. |
| `docker` | `image`, `tool` | صورة Docker المراد فحصها. `tool` إما `trivy` أو `grype`. |
| `repository` | `repoUrl` | رابط HTTPS لمستودع Git عام، من دون بيانات اعتماد أو منفذ غير قياسي أو query أو fragment. يستخدم Trivy. |
| `url` | قيمة نصية للرابط | نطاق HTTPS عام على المنفذ 443، من دون مسار أو query أو fragment أو بيانات اعتماد. يستخدم testssl.sh. |

كل عنصر داخل `findings` في `aws` و`eks` يتطلب `id`, `title`, `severity`, `service`, `ruleId`. قيم `severity`: `critical`, `high`, `medium`, `low`, `informational`. الحقل `status` اختياري وقيمه `active`, `resolved`, `suppressed`.

أمثلة أجسام مختصرة للأنواع الأخرى:

```json
{
  "eks": {
    "clusterArn": "arn:aws:eks:eu-west-1:123456789012:cluster/demo-cluster",
    "scanId": "eks-scan-001",
    "findings": []
  }
}
```

```json
{
  "repository": {
    "repoUrl": "https://github.com/owner/public-repository"
  }
}
```

```json
{
  "url": "https://example.com"
}
```

```json
{
  "docker": {
    "image": "nginx:1.27",
    "tool": "grype"
  }
}
```

الرد يتضمن `data.jobId` ومعرّفات الفحوصات التي أُنشئت. يرجع الخادم `201 Created` عند إرسال بيانات AWS/EKS فقط، و`202 Accepted` عندما يتضمن الطلب فحص Docker أو مستودع أو URL يعمل في الخلفية.

### قراءة تقرير المهمة أو الفحص

```http
GET /scans/:scanId
```

مرّر `jobId` الذي أعاده `POST /post/scan` للحصول على حالة المهمة وكل الفحوصات التابعة لها. أثناء التنفيذ يرجع الخادم `202 Accepted` مع رسالة أن المهمة ما زالت قيد العمل. بعد انتهائها يرجع `200 OK` مع ملخص مثل `status`, `totalScans`, `completedScans`, `failedScans` ومصفوفة `scans`.

حالات المهمة: `pending`, `running`, `completed`, `partially_failed`, `failed`. حالات الفحص: `pending`, `running`, `completed`, `failed`.

إذا لم يوجد المعرّف، يرجع `404 Not Found`. أخطاء التحقق من المدخلات ترجع `400 Bad Request` مع `message` ومصفوفة `errors` توضح الحقل والسبب.

## دورة الفحص وتخزين النتائج

1. يتحقق الخادم من شكل الطلب وينشئ سجل `ScanJob` وسجلات `Scan` في MongoDB.
2. تُحفظ نتائج AWS وEKS المقدمة في الطلب مباشرة. أما فحوصات Docker وGit وURL فتبدأ بعد إرسال الرد وتعمل في الخلفية، بالتتابع داخل المهمة.
3. تتغير حالة الفحص والمهمة أثناء التشغيل، وتُحدّث أعداد الفحوصات المكتملة والفاشلة.
4. تُنشأ فهارس TTL على `createdAt` لحذف سجلات الفحوصات والمهام بعد 3600 ثانية تقريبًا. توقيت الحذف الفعلي يعتمد على دورة TTL في MongoDB وقد يتأخر قليلًا.

الفهرسة تُنشأ عند بدء الخادم. يلزم أن يكون مستخدم MongoDB قادرًا على إنشاء الفهارس إذا لم تكن موجودة.

## بنية المشروع

```text
.
├── controllers/       # حفظ بيانات AWS/EKS وتشغيل أدوات الفحص
├── models/            # مخططات MongoDB للفحوصات والمهام
├── modules/           # التحقق من الطلبات وتحديث حالة المهام
├── routes/            # مسارات API وقواعد التحقق
├── scripts/           # سكربت إدخال بيانات أولية
├── .dockerignore
├── .env.example       # نموذج إعدادات محلية بلا أسرار
├── .gitignore
├── Dockerfile
├── README.md
├── package.json
└── server.js          # إعداد Express واتصال MongoDB
```

## أوامر npm

| الأمر | الوظيفة |
| --- | --- |
| `npm start` | تشغيل الخادم. |
| `npm run dev` | تشغيل الخادم عبر nodemon للتطوير. |
| `npm run seed` | محاولة إدخال سجل AWS تجريبي باستخدام `MONGODB_URI`. |

> **ملاحظة عن seed:** السكربت الحالي ينشئ سجل `Scan` من دون `jobId`، بينما المخطط يطلب هذا الحقل؛ لذلك يحتاج السكربت إلى إصلاح قبل الاعتماد عليه.

## ملاحظات الأمان والتشغيل

- لا ترفع ملف `.env` أو بيانات اتصال MongoDB أو مفاتيح AWS أو أي أسرار. استخدم `.env.example` للقيم التوضيحية فقط.
- نقاط النهاية لا تتطلب مصادقة؛ أي شخص يستطيع الوصول إليها يمكنه إرسال طلبات وفحص موارد عامة وقراءة تقارير يعرف معرّفها.
- CORS حاليًا يسمح بالوصول من أي مصدر. قيّده إلى واجهة موثوقة في بيئة النشر.
- فحص Docker يشغّل Trivy أو Grype كعملية نظام. فحص Git يشغّل Trivy، وفحص HTTPS يشغّل testssl.sh. يجب توفير الأدوات محليًا أو استخدام صورة Docker المجهزة.
- رابط المستودع يجب أن يكون عامًا. لا تُرسل رموز وصول أو روابط مستودعات خاصة.
- الفحوصات موجهة للأصول التي تملكها أو لديك تصريح صريح بفحصها.
- يستورد المشروع `license: ISC` في `package.json`، لكن لا يوجد ملف `LICENSE` حاليًا؛ أضف ملف ترخيص إذا أردت نشر المشروع للعامة بترخيص واضح.

