# المعطيات الخارجية المستخدمة (واحدة فقط)

## IAM-UEBA Dataset

* المؤلفون: Vicente Jesús Mayor Gallego، Rafael María Estepa Alonso، Antonio José Estepa Alonso،
  Jesús E. Díaz-Verdejo.
* الناشر: Zenodo، 22 سبتمبر 2026. `doi:10.5281/zenodo.22871318`
* الترخيص: **CC BY 4.0** (يسمح بالاستخدام والتوزيع مع نسبة العمل).
* المحتوى: 2,184,272 حدث مصادقة/تخويل من منتج IAM سحابي، برموز مجهولة الهوية، **بلا أي تسميات
  هجوم أو حوادث**، وبلا بيانات شخصية.
* ما استُخدم منه: قناة `login_portal` فقط (أحداث دخول المستخدمين). شريحة 63 ميغابايت من بداية
  الملف (15400 حدث محوَّل، 141 مستخدماً).
* ما لم يُستخدم: أي قناة أخرى (`system_jobs`, `provisioning_api`, `service_api`, `admin_console`).

### التحويل الذي طُبّق (`ext_iam.py`)

| عمود المصدر | الحقل في سجل المختبر |
|---|---|
| `actor` | اسم المستخدم |
| `geo_ip` (رمز `<ip:N>`) | عنوان في نطاق التوثيق RFC 5737، ثابت لكل رمز (لا عنوان حقيقي) |
| `geo_city` (رمز `<city:N>`) أو فارغ | المدينة، أو `مجهول` |
| `os_family` + `browser_family` | الجهاز |
| `action=log_in` | `login_ok` |
| `action=exceed_failed_password_limit` | `login_fail` |
| `action=request_password_reset` | `reset_request` |
| — (غير موجود في المصدر) | `mfa` غير معروف، لا يُفترض صفراً ولا واحداً |

### حدود يجب ذكرها

1. **لا تسميات**، فالأرقام في `results/ext_iam.json` معدّلات تنبيه لا دقة.
2. كل حدث `exceed_failed_password_limit` **يجمع** عدة محاولات فاشلة، فقراءته كـ«فشل واحد» تُضخّم
   سلسلة الفشل. اختبار الحساسية في `results/ext_iam_dedup.json`.
3. أحداث غير محوَّلة: `log_out` (804)، `flag_session_mismatch` (222)، `close_session` (222)،
   `exceed_session_limit` (13). الأخير إشارة أمنية لا يعالجها المحرك اليوم.
4. الشريحة من بداية الملف لا من كل السنوات، والتواريخ 2021-2022 فقط.

### نسبة العمل

Mayor Gallego, V. J., Estepa Alonso, R. M., Estepa Alonso, A. J., & Díaz-Verdejo, J. E. (2026).
IAM-UEBA Dataset [Data set]. Zenodo. https://doi.org/10.5281/zenodo.22871318 — CC BY 4.0.
الحالات المشتقة في `data/ext_iam_cases_*.jsonl` أعمال مشتقة، توزَّع تحت نفس الترخيص مع نسبة العمل أعلاه.
