"""
Uzbek (Latin script) text for everything a visitor reads.

The detection engines produce English, and stay that way: they run without Django
(CLI, API, benchmark harness) and the standards they map to — MASVS, MASWE, CWE —
are English. This catalogue is applied at render time, keyed by the engines'
stable identifiers, so a missing entry falls back to the English original rather
than to an empty string.

Orthography follows the 1995 Latin alphabet: oʻ and gʻ use U+02BB, and the tutuq
belgisi (maʼlumot) uses U+02BC — not the ASCII apostrophe.
"""

# -- rules: rule_id -> (title, description, remediation) ---------------------
RULES: dict[str, tuple[str, str, str]] = {
    # E1 — manifest & configuration
    "M01_DEBUGGABLE": (
        "Ilova debug rejimida yigʻilgan",
        "android:debuggable=\"true\" bayrogʻi ADB orqali qurilmaga ulangan har qanday kishiga ilova "
        "jarayoniga debugger ulash, xotirani nusxalash va ilova nomidan istalgan kodni ishga tushirish "
        "imkonini beradi. Relizga chiqariladigan buildlarda bu bayroq boʻlmasligi kerak.",
        "Manifestdan android:debuggable atributini olib tashlang (reliz buildlarida u sukut boʻyicha "
        "false) va tarqatish uchun ishlatiladigan build variantini tekshiring.",
    ),
    "M02_ALLOW_BACKUP": (
        "Ilova maʼlumotlarini ADB orqali zaxiralash mumkin",
        "android:allowBackup=\"true\" (yoki API 31 dan past versiyalarda koʻrsatilmagan boʻlsa) "
        "`adb backup` buyrugʻi orqali ilovaning shaxsiy maʼlumotlarini — maʼlumotlar bazalari va "
        "sozlamalarini — hujumchi nazoratidagi kompyuterga eksport qilishga ruxsat beradi.",
        "android:allowBackup=\"false\" qiling. Agar zaxiralash kerak boʻlsa, uni "
        "android:fullBackupContent yoki android:dataExtractionRules bilan cheklang va maxfiy "
        "fayllarni chiqarib tashlang.",
    ),
    "M03_CLEARTEXT_TRAFFIC": (
        "Shifrlanmagan (HTTP) tarmoq trafigiga ruxsat berilgan",
        "Ilova shifrlanmagan HTTP ulanishlariga ruxsat beradi, natijada har qanday umumiy tarmoqda "
        "trafikni ushlab qolish va oʻzgartirish mumkin boʻladi.",
        "android:usesCleartextTraffic=\"false\" qiling va cleartextTrafficPermitted=\"false\" boʻlgan "
        "Network Security Config qoʻshing; barcha manzillarni HTTPS ga oʻtkazing.",
    ),
    "M04_NSC_USER_TRUST_ANCHORS": (
        "Network Security Config foydalanuvchi oʻrnatgan sertifikatlarga ishonadi",
        "<certificates src=\"user\"/> yozuvi ilovani qurilma egasi oʻrnatgan sertifikat markazlariga "
        "ishonishga majbur qiladi. Bu sertifikat oʻrnata oladigan har qanday kishiga TLS trafikini "
        "oson ushlab qolish imkonini beradi.",
        "Reliz konfiguratsiyasidagi base-config va domain-config boʻlimlaridan src=\"user\" ni olib "
        "tashlang; uni faqat <debug-overrides> ichida qoldiring.",
    ),
    "M05_NSC_DEBUG_OVERRIDES": (
        "Network Security Config ichida debug sozlamalari qolgan",
        "<debug-overrides> boʻlimi mavjud. debuggable=false boʻlganda Android uni eʼtiborsiz "
        "qoldiradi, lekin uning reliz faylida borligi debug konfiguratsiyasi tarqatishga sizib "
        "chiqqanini koʻrsatadi.",
        "debug-overrides boʻlimini faqat debug source set ichida saqlang.",
    ),
    "M06_EXPORTED_COMPONENT": (
        "Ruxsat bilan himoyalanmagan, tashqariga ochiq komponent",
        "Bu komponentga qurilmadagi istalgan boshqa ilova murojaat qila oladi va u hech qanday "
        "android:permission eʼlon qilmagan. Komponent mantiqiga qarab bu intent soxtalashtirish, "
        "maʼlumotlarga ruxsatsiz kirish yoki imtiyozlarni oshirishga olib kelishi mumkin.",
        "Tashqi kirish moʻljallanmagan boʻlsa android:exported=\"false\" qiling; aks holda uni "
        "signature darajasidagi ruxsat bilan himoyalang va kelayotgan barcha intentlarni tekshiring.",
    ),
    "M07_WEAK_CUSTOM_PERMISSION": (
        "Himoya darajasi zaif boʻlgan maxsus ruxsat",
        "Maxsus ruxsat protectionLevel \"normal\" (yoki koʻrsatilmagan) bilan eʼlon qilingan. Istalgan "
        "ilova uni foydalanuvchiga bildirmasdan olishi mumkin, shuning uchun u himoya qilayotgan "
        "komponentlar amalda himoyasiz.",
        "Ichki komponentlarni himoya qiladigan ruxsatlar uchun protectionLevel=\"signature\" dan "
        "foydalaning.",
    ),
    "M08_LOW_MIN_SDK": (
        "minSdkVersion juda past",
        "Runtime ruxsatlar modeli (API 23) va zamonaviy TLS sozlamalaridan oldingi qurilmalar "
        "xavfsizlik yangilanishlarini olmaydi; ularni qoʻllab-quvvatlash har bir foydalanuvchi uchun "
        "hujum yuzasini kengaytiradi.",
        "Hujjatlashtirilgan zarurat boʻlmasa, minSdkVersion ni kamida 23 ga (yaxshisi 26 va undan "
        "yuqoriga) koʻtaring.",
    ),
    "M09_STALE_TARGET_SDK": (
        "targetSdkVersion platforma himoyalaridan orqada qolgan",
        "Past targetSdkVersion ilovani keyingi Android versiyalarida joriy qilingan himoya "
        "mexanizmlaridan chiqarib qoʻyadi: scoped storage, tashqariga ochiq komponentlar nazorati, "
        "shifrlanmagan trafikni bloklash, PendingIntent oʻzgaruvchanligi.",
        "Joriy yoki oldingi Android API darajasini nishonga oling va xatti-harakatdagi oʻzgarishlarni "
        "moslang.",
    ),
    "M10_SHARED_USER_ID": (
        "sharedUserId oʻrnatilgan",
        "Bir xil foydalanuvchi ID ga ega ilovalar bitta sandbox'ni baham koʻradi: xuddi shu kalit bilan "
        "imzolangan va xuddi shu sharedUserId ni eʼlon qilgan istalgan ilova bu ilovaning shaxsiy "
        "maʼlumotlarini oʻqiy oladi. Bu atribut API 29 dan beri eskirgan.",
        "android:sharedUserId ni olib tashlang; kerak boʻlsa android:sharedUserMaxSdkVersion yordamida "
        "koʻchiring.",
    ),
    "M11_TASK_HIJACK": (
        "Activity sozlamasi vazifani egallab olishga (StrandHogg) zaif",
        "API 28 dan past nishonda maxsus taskAffinity yoki singleTask/singleInstance ishga tushirish "
        "rejimiga ega tashqariga ochiq activity zararli vazifa ichiga joylashtirilishi mumkin, bu esa "
        "interfeysni soxtalashtirishga imkon beradi.",
        "Maxfiy activity'lar uchun android:taskAffinity=\"\" qiling, keraksiz joyda singleTask "
        "ishlatmang va targetSdkVersion ni koʻtaring.",
    ),
    "M12_PROVIDER_GRANT_URI": (
        "Tashqariga ochiq ContentProvider ruxsatsiz URI huquqlarini beradi",
        "grantUriPermissions=\"true\" va oʻqish/yozish ruxsatisiz tashqariga ochiq provider boshqa "
        "ilovalarga URI huquqlari orqali uning maʼlumotlariga doimiy kirish imkonini beradi.",
        "exported=\"false\" qiling yoki android:readPermission va android:writePermission talab qiling, "
        "huquqlarni <grant-uri-permission> yoʻllari bilan cheklang.",
    ),
    "M13_UNVERIFIED_DEEP_LINK": (
        "App Links tasdigʻisiz HTTP(S) deep link",
        "Intent-filter http/https manzillarini android:autoVerify=\"true\" siz qayta ishlaydi, shuning "
        "uchun zararli ilova xuddi shu URL andozasini roʻyxatdan oʻtkazib, shu ilovaga moʻljallangan "
        "havolalarni ushlab qolishi mumkin.",
        "android:autoVerify=\"true\" qoʻshing va assetlinks.json faylini eʼlon qiling; barcha deep link "
        "parametrlarini tekshiring.",
    ),
    "M14_DANGEROUS_PERMISSIONS": (
        "Soʻralgan xavfli ruxsatlar roʻyxati",
        "Runtime (xavfli) va maxfiy ruxsatlar roʻyxati. Bu oʻz-oʻzidan zaiflik emas: maʼlumotlar oqimi "
        "tekshiruvi har bir ruxsatni uni haqiqatan ishlatadigan kod bilan solishtiradi.",
        "Faqat ilovaning asosiy funksiyasi uchun zarur ruxsatlarni soʻrang va ilova ichida sababini "
        "tushuntiring.",
    ),
    "M15_SENSITIVE_PERMISSIONS": (
        "Juda maxfiy imkoniyat beruvchi ruxsat soʻralgan",
        "QUERY_ALL_PACKAGES, BIND_ACCESSIBILITY_SERVICE yoki READ_LOGS kabi ruxsatlar keng kuzatuv "
        "imkoniyatini beradi va doʻkon siyosati bilan cheklangan.",
        "Zarur boʻlmasa olib tashlang; doʻkon tekshiruvi uchun asosni hujjatlashtiring.",
    ),
    "M16_NO_NSC": (
        "Network Security Config eʼlon qilinmagan",
        "Network Security Config boʻlmasa, ilova platformaning sukut boʻyicha sozlamalariga tayanadi; "
        "targetSdk 28 dan past boʻlsa, bu shifrlanmagan trafikka ruxsat va sertifikat pinning yoʻqligini "
        "bildiradi.",
        "res/xml/network_security_config.xml faylini cleartextTrafficPermitted=\"false\" bilan qoʻshing "
        "va kerak joyda <pin-set> yozuvlarini kiriting.",
    ),
    "M17_TAPJACKING_ABSENT": (
        "Hech bir activity tapjacking himoyasini eʼlon qilmagan",
        "Manifestdagi hech bir activity (yoki application) android:filterTouchesWhenObscured=\"true\" "
        "ni oʻrnatmagan. Boshqa ilova chizgan shaffof oynadan foydalanib, foydalanuvchi tasdiqlash yoki "
        "toʻlov tugmasini bosyapti deb oʻylaganida, bosish aslida ushbu ilova tugmasiga tushadi. "
        "Platforma bu himoyani sukut boʻyicha yoqmaydi: har bir maxfiy ekran oʻzi tanlab yoqishi kerak.",
        "Har bir maxfiy activity (kirish, toʻlov, ruxsat berish) ildiz view'ida "
        "android:filterTouchesWhenObscured=\"true\" ni qoʻying, yoki hammasiga birdaniga qoʻllash uchun "
        "<application>'ga qoʻying. Oʻz view'laringizda onFilterTouchEventForSecurity ni yoping.",
    ),

    # E6 — signing & integrity
    "S01_UNSIGNED": (
        "APK imzolanmagan",
        "Imzo topilmadi. Imzosiz paketni haqiqiy qurilmaga oʻrnatib boʻlmaydi: bu yoki build "
        "artefakti, yoki oʻzgartirilgan paket.",
        "Reliz buildlarini reliz kaliti bilan v2 yoki undan yuqori sxemada imzolang.",
    ),
    "S02_V1_ONLY": (
        "APK faqat v1 (JAR) sxemasi bilan imzolangan",
        "v1 imzosi faqat ZIP yozuvlarini qamraydi, arxiv tuzilmasini emas. Android 5.0–8.0 da bu Janus "
        "hujumiga (CVE-2017-13156) imkon beradi: APK boshiga qoʻshilgan DEX bajariladi, imzo esa hamon "
        "toʻgʻri deb tasdiqlanadi.",
        "v2 va v3 imzolashni yoqing (apksigner yoki Gradle v2SigningEnabled); v1 ni faqat minSdk < 24 "
        "uchun qoldiring.",
    ),
    "S03_DEBUG_CERT": (
        "APK Android debug sertifikati bilan imzolangan",
        "Imzo sertifikati SDK ning standart debug kaliti (CN=Android Debug). Android SDK ga ega har kim "
        "qurilma xuddi shu dasturchidan deb qabul qiladigan yangilanishlar yarata oladi.",
        "Himoyalangan keystore'da saqlanadigan reliz kaliti bilan imzolang; debug imzoli buildlarni "
        "hech qachon tarqatmang.",
    ),
    "S04_WEAK_KEY": (
        "Imzo kaliti tavsiya etilgan kuchdan past",
        "Imzo sertifikatining ochiq kaliti 2048 bitdan qisqa (RSA) yoki zaif egri chiziqdan foydalanadi. "
        "Bu har bir yangilanishning yaxlitlik kafolatini zaiflashtiradi.",
        "Yangi 4096 bitli RSA yoki P-256 EC imzo kaliti yarating va APK Signature Scheme v3 kalit "
        "almashtirish orqali oʻting.",
    ),
    "S05_SHA1_SIGNATURE": (
        "Sertifikat SHA-1 bilan imzolangan",
        "Imzo sertifikati imzo algoritmida SHA-1 dan foydalanadi. SHA-1 da toʻqnashuv hujumlari amalda "
        "isbotlangan.",
        "Sertifikatni SHA-256 bilan qayta chiqaring (sha256WithRSAEncryption yoki ecdsa-with-SHA256).",
    ),
    "S06_CERT_VALIDITY": (
        "Imzo sertifikatining amal qilish muddatida muammo",
        "Sertifikat muddati oʻtgan, hali kuchga kirmagan yoki ilovaning hayot sikli uchun juda tez "
        "tugaydi. Android oʻrnatishda muddatni tekshirmaydi, lekin doʻkonlar va yangilash mexanizmlari "
        "tekshiradi.",
        "Nashr qilingandan keyin kamida 25 yil amal qiladigan sertifikatdan foydalaning.",
    ),
    "S07_SIGNER_INFO": (
        "Imzolovchi sertifikat haqida maʼlumot",
        "Kelib chiqishini tasdiqlash va versiyalarni solishtirish uchun yozib olingan sertifikat izlari "
        "va imzo sxemalari.",
        "Harakat talab qilinmaydi.",
    ),

    # E5 — secrets
    "K01_HARDCODED_CREDENTIAL": (
        "Ilova paketiga yozib qoʻyilgan hisob maʼlumoti",
        "Paketga maʼlum provayder formatiga mos keladigan hisob maʼlumoti joylashtirilgan. APK ichidagi "
        "har qanday narsani uni yuklab olgan istalgan kishi oʻqiy oladi: paket maxfiy maʼlumotlar "
        "ombori emas. Build tarqatilgan paytdan boshlab bu hisob maʼlumoti ochiq deb hisoblanishi kerak.",
        "Hisob maʼlumotini bekor qiling va almashtiring, keyin unga muhtoj amalni oʻz serveringizdagi "
        "autentifikatsiyalangan manzil orqasiga oʻtkazing. Mijoz tomonidagi kalit muqarrar boʻlsa, uni "
        "paket nomi va imzo sertifikati bilan cheklang va minimal API doirasiga toraytiring.",
    ),
    "K02_HIGH_ENTROPY_SECRET": (
        "Hisob maʼlumotiga oid joydagi yuqori entropiyali qiymat",
        "Yuqori entropiyali satr hisob maʼlumotiga oid soʻzlar yonida joylashgan, lekin hech qaysi maʼlum "
        "provayder formatiga mos kelmaydi. Ichki xizmatlar va obfuskatsiya qilingan ilovalarning kalitlari "
        "aynan shunday aniqlanadi — u yerda andoza boʻyicha qidiruv hech narsa topmaydi.",
        "Qiymat haqiqiy hisob maʼlumoti ekanini tekshiring. Shunday boʻlsa — almashtiring va serverga "
        "koʻchiring; boʻlmasa topilmani soxta deb yoping va sababini yozib qoldiring.",
    ),
    "K03_PRIVATE_KEY_MATERIAL": (
        "Paket ichida yopiq kalit joylashgan",
        "Paketga yopiq kalit bloki joylashtirilgan. Har bir oʻrnatish bir xil kalitga ega, shuning uchun "
        "u hech qanday haqiqiylik yoki maxfiylik kafolatini bermaydi va buzilgan deb hisoblanishi kerak.",
        "Kalitni bekor qiling va qayta chiqaring. Qurilmada ishlatiladigan kalitlar qurilmaning oʻzida "
        "yaratilishi va Android Keystore'da saqlanishi kerak — u yerda ular ilova oʻqiy oladigan xotiradan "
        "tashqarida turadi.",
    ),
    "K04_CREDENTIAL_IN_URL": (
        "URL ichiga joylashtirilgan hisob maʼlumoti",
        "URL ichida ochiq hisob maʼlumotlari bor. Bunday URL'lar proksi serverlar, server jurnallari, xato "
        "hisobotchilari va analitika SDK'lari tomonidan yozib olinadi, shuning uchun hisob maʼlumoti "
        "ilovadan ancha uzoqqa sizib chiqadi.",
        "URL ichidagi hisob maʼlumotlarini olib tashlang, ularni almashtiring va TLS orqali sarlavha "
        "(header) yordamida autentifikatsiya qiling.",
    ),
    "K05_BACKEND_CREDENTIAL": (
        "Mobil ilovada server tomonidagi hisob maʼlumoti",
        "Serverga tegishli hisob maʼlumoti — maʼlumotlar bazasiga ulanish satri, bulut xizmat hisobi "
        "kaliti yoki xabar serveri kaliti — mijoz ilovasida mavjud. Ular biror foydalanuvchiga "
        "berilishi kerak boʻlganidan ancha keng huquqlar beradi va ortidagi xizmatga koʻpincha "
        "internetdagi istalgan qurilmadan toʻgʻridan-toʻgʻri ulanish mumkin.",
        "Hisob maʼlumotini darhol almashtiring va xizmatni ruxsatsiz kirishlar uchun tekshiring. Unga "
        "muhtoj har bir amalni har bir foydalanuvchi huquqini tekshiradigan autentifikatsiyalangan API "
        "orqasiga oʻtkazing.",
    ),
    "K06_UNVERIFIED_ENDPOINT": (
        "Kirish nazoratini tekshirish kerak boʻlgan server manzili",
        "Xavfsizligi butunlay server tomonidagi qoidalarga bogʻliq boʻlgan manzil topildi. Uning "
        "mavjudligi zaiflik emas, lekin ochiq qoldirilgan sozlama koʻpincha maʼlumotlar sizib chiqishiga "
        "sabab boʻladi va buni mijozni statik tahlil qilish orqali aniqlab boʻlmaydi.",
        "Xizmatning kirish qoidalari autentifikatsiyasiz oʻqish va yozishni rad etishini tekshiring va "
        "buni autentifikatsiyasiz mijozdan sinab koʻring.",
    ),

    # E4 — cryptographic misuse
    "C01_WEAK_HASH": (
        "Buzilgan yoki zaif xesh algoritmi",
        "Ilova amalda toʻqnashuv hujumlari mavjud boʻlgan xesh algoritmini soʻraydi. MD5 va SHA-1 "
        "imzolar, yaxlitlik tekshiruvlari, parollar va har qanday xavfsizlik qarori uchun ishlatilmasligi "
        "kerak. Ular faqat xavfsizlikka aloqasi boʻlmagan maqsadlarda, masalan kesh kalitlari uchun maqbul.",
        "Yaxlitlik uchun SHA-256 yoki SHA-3, autentifikatsiya uchun HMAC-SHA256, parollar uchun esa maxsus "
        "parol xeshi — Argon2id, scrypt yoki iteratsiyalari koʻp boʻlgan PBKDF2 dan foydalaning.",
    ),
    "C02_ECB_MODE": (
        "Blokli shifr ECB rejimida ishlatilgan",
        "ECB bir xil ochiq matn bloklarini bir xil shifrlangan bloklarga aylantiradi, shuning uchun ochiq "
        "matn tuzilmasi sizib chiqadi va semantik xavfsizlik taʼminlanmaydi. Shifrlangan maʼlumotdagi "
        "naqshlar koʻrinib qoladi.",
        "Autentifikatsiyali rejimdan foydalaning: har bir xabar uchun noyob 12 baytli nonce bilan "
        "AES/GCM/NoPadding, yoki alohida HMAC bilan birga AES/CBC/PKCS7Padding (encrypt-then-MAC).",
    ),
    "C02_ECB_DEFAULT": (
        "Shifr rejimsiz soʻralgan, natijada ECB ishlatiladi",
        "Faqat algoritm nomi koʻrsatilgan transformatsiya rejimni provayderga qoldiradi, blokli shifrlar "
        "uchun JCA ning sukut qiymati esa ECB. Kod rejim tanlanmagandek koʻrinadi, aslida esa eng zaif "
        "rejim tanlanadi.",
        "Rejim va paddingni har doim aniq koʻrsating, masalan \"AES/GCM/NoPadding\".",
    ),
    "C03_STATIC_IV": (
        "Oʻzgarmas yoki nollardan iborat initsializatsiya vektori (IV)",
        "Shifrga yetib borayotgan IV kompilyatsiya vaqtidagi konstanta, koʻpincha toʻliq nollardan "
        "iborat massiv. Oʻzgarmas IV CBC ni deterministik qiladi — bir xil ochiq matnlar bir xil "
        "shifrlangan matn beradi — GCM da esa bitta kalit ostida takrorlangan nonce halokatli: u istalgan "
        "xabarni soxtalashtirishga imkon beradi.",
        "Har bir shifrlash uchun SecureRandom orqali yangi IV yarating va uni shifrlangan matn bilan "
        "birga yuboring. IV maxfiy emas, lekin bitta kalit ostida hech qachon takrorlanmasligi kerak.",
    ),
    "C04_HARDCODED_KEY": (
        "Kodga yozib qoʻyilgan kriptografik kalit",
        "SecretKeySpec ga yetib borayotgan kalit paketdagi literaldan olingan. Har bir oʻrnatish bir xil "
        "kalitga ega va uni APK dan istalgan kishi oʻqiy oladi, shuning uchun shifrlash ilovaga ega "
        "hujumchiga qarshi hech qanday maxfiylik bermaydi — ilova esa hammada bor.",
        "Kalitlarni har bir foydalanuvchi uchun kuchli KDF yordamida hisob maʼlumotidan hosil qiling yoki "
        "qurilmada yaratib, Android Keystore'da saqlang. Agar shifrni server ochishi kerak boʻlsa, kalitni "
        "serverda saqlang.",
    ),
    "C05_INSECURE_RANDOM": (
        "Xavfsizlik uchun kriptografik boʻlmagan tasodifiy son generatori",
        "java.util.Random va Math.random() chiziqli kongruent generatorlar: ularning natijasini bir nechta "
        "kuzatuvdan oldindan aytish mumkin va boshlangʻich qiymatini taxmin qilish oson. Ulardan olingan "
        "qiymat kalit, IV, nonce, tuz, token yoki sessiya identifikatori boʻla olmaydi.",
        "Boshlangʻich qiymat bermasdan java.security.SecureRandom dan foydalaning — u platformaning "
        "entropiya manbasidan foydalanadi.",
    ),
    "C06_SEEDED_SECURE_RANDOM": (
        "SecureRandom konstanta bilan boshlangan",
        "Oʻzgarmas boshlangʻich qiymat (seed) berish SecureRandom natijasini takrorlanadigan qiladi va u "
        "taʼminlashi kerak boʻlgan oldindan aytib boʻlmaslikni yoʻq qiladi. Android'da yangi obyektdagi "
        "setSeed tizim entropiyasini toʻldirmaydi, balki uning oʻrnini egallaydi.",
        "SecureRandom ga hech qachon seed bermang. Standart konstruktor platforma tomonidan allaqachon "
        "toʻgʻri boshlangan.",
    ),
    "C07_WEAK_PBE": (
        "Paroldan kalit hosil qilish zaif",
        "Kalit hosil qilish parametrlari oflayn taxmin qilish hujumini sekinlashtirish uchun juda zaif: "
        "iteratsiyalar soni kam yoki tuz kodga yozib qoʻyilgan yoxud qisqa. Kodga yozilgan tuz bitta oldindan "
        "hisoblangan jadval bilan barcha oʻrnatishlarga birdaniga hujum qilish imkonini ham beradi.",
        "PBKDF2-HMAC-SHA256 uchun kamida 210 000 iteratsiyadan foydalaning (yoki Argon2id/scrypt ga "
        "oʻting), har bir foydalanuvchi uchun SecureRandom bilan yaratilgan kamida 8 baytli tuz bilan va "
        "uni hosil qilingan qiymat bilan birga saqlang.",
    ),
    "C08_TRUST_ALL_MANAGER": (
        "Har qanday sertifikatni qabul qiladigan TrustManager",
        "Klass X509TrustManager ni boʻsh tekshiruv metodlari bilan amalga oshiradi, shuning uchun ilova "
        "istalgan manbadan istalgan sertifikatni qabul qiladi. TLS hamon shifrlaydi, lekin endi "
        "haqiqiylikni tasdiqlamaydi: tarmoq yoʻlidagi har qanday kishi oʻzi imzolagan sertifikat bilan "
        "butun trafikni ushlab qolishi va oʻzgartirishi mumkin.",
        "Maxsus TrustManager ni oʻchiring va platformaning ishonch omboriga tayaning. Xususiy sertifikat "
        "markazi kerak boʻlsa, tekshiruvni oʻchirish oʻrniga uni Network Security Config orqali pin qiling.",
    ),
    "C09_PERMISSIVE_HOSTNAME_VERIFIER": (
        "Har qanday host nomini qabul qiladigan HostnameVerifier",
        "Tekshiruvchi shartsiz true qaytaradi, shuning uchun istalgan domen uchun berilgan haqiqiy "
        "sertifikat bu ilovaning manzillari uchun ham qabul qilinadi. Oʻz domeni uchun qonuniy "
        "sertifikatga ega hujumchi ilova serverining oʻrnini egallashi mumkin.",
        "Maxsus tekshiruvchini olib tashlang; standart amalga oshirish host nomini sertifikatning subject "
        "va SAN maydonlari bilan solishtiradi.",
    ),
    "C10_BROKEN_CIPHER": (
        "Buzilgan yoki eskirgan shifrlash algoritmi",
        "Shifr kriptografik jihatdan buzilgan yoki kalit uzunligi yetarli emas. Oddiy DES ning 56 bitli "
        "kalitini toʻliq tanlash bilan ochish mumkin; RC4 da ochiq matnni tiklash hujumlari amalda mavjud; "
        "3DES Sweet32 hujumi bilan cheklangan.",
        "GCM rejimida AES-256 dan foydalaning. Oqimli shifr kerak boʻlsa — ChaCha20-Poly1305.",
    ),
    "C11_WEAK_ASYMMETRIC": (
        "Asimmetrik kriptografiya zaif sozlangan",
        "PKCS#1 v1.5 padding bilan ishlatilgan RSA padding-oracle hujumlariga (Bleichenbacher) zaif, "
        "2048 bitdan qisqa kalitlar esa endi yetarli himoya bermaydi.",
        "Kamida 2048 bitli kalitlar bilan RSA/ECB/OAEPWithSHA-256AndMGF1Padding dan foydalaning yoki yangi "
        "loyihalarda elliptik egri kalitlarini (P-256 yoki undan kuchli) afzal koʻring.",
    ),
    "C12_HARDCODED_KEYSTORE_PASSWORD": (
        "Kodga yozib qoʻyilgan keystore yoki kalit paroli",
        "Paket ichidagi keystore literal parol bilan himoyalangan, shuning uchun APK ni ochgan istalgan "
        "kishi keystore tarkibini oʻqiy oladi. CryptoGuard tadqiqoti bu holat deyarli butunlay ilova "
        "kodidan emas, ulangan kutubxonalardan kelishini aniqlagan.",
        "Parol bilan himoyalangan keystore'ni ilova ichida tarqatmang. Himoyasini paket ichidagi sir emas, "
        "platformaning oʻzi taʼminlaydigan Android Keystore'dan foydalaning.",
    ),
    "C13_OBSOLETE_TLS": (
        "Eskirgan TLS yoki SSL protokoli soʻralgan",
        "Soʻralgan protokol eskirgan yoki buzilgan. SSLv2 va SSLv3 butunlay buzilgan (POODLE); TLS 1.0 va "
        "1.1 RFC 8996 bilan eskirgan deb eʼlon qilingan va yirik xizmatlar ularni rad etadi. Umumiy \"TLS\" "
        "va \"SSL\" nomlari versiyani provayderga qoldiradi.",
        "\"TLSv1.3\" ni (yoki eng past chegara sifatida \"TLSv1.2\" ni) aniq soʻrang va provayder sukut "
        "qiymatlariga tayanmasdan soketda yoqilgan protokollarni belgilang.",
    ),
    "C14_NO_HARDWARE_KEYSTORE": (
        "Kalitlar Android Keystore'dan tashqarida saqlanmoqda (tavsiya)",
        "Ilova kalitlarni oʻz xotirasida yaratadi va Android Keystore'dan foydalanish kuzatilmadi. Bunday "
        "kalitlarni root qilingan qurilmadan, xotira nusxasidan yoki zaxira nusxadan tiklash mumkin; "
        "Keystore kalitlari esa eksport qilinmaydi va apparat bilan himoyalangan boʻlishi mumkin.",
        "Kalitlarni KeyGenParameterSpec bilan Android Keystore orqali yarating va ishlating, shunda kalit "
        "materiali ilova xotirasiga hech qachon tushmaydi. Maxfiy maʼlumotni himoya qiladigan kalitlar "
        "uchun setUserAuthenticationRequired qoʻshing.",
    ),

    # E3 — privacy data flow
    "P01_SENSITIVE_DATA_EGRESS": (
        "Shaxsiy maʼlumot qurilmadan tashqariga chiqib ketmoqda",
        "Shaxsiy maʼlumotlar API'sidan oʻqilgan qiymat uni ilovadan tashqariga yuboradigan kanalga yetib "
        "boradi: tarmoq soʻrovi, SMS, boshqa ilovaga xabar yoki WebView. Maʼlumot oqimi bytecode izi "
        "sifatida koʻrsatilgan, shuning uchun bu daʼvoni ishonib emas, tekshirib qabul qilish mumkin. "
        "Statik tahlil yoʻl mavjudligini isbotlaydi; uzatish foydalanuvchiga maʼlum qilingan va rozilik "
        "bilan qamrab olinganmi — bu ilovaning maxfiylik siyosatiga oid savol, bu vosita esa uni oʻqimaydi.",
        "Uzatish zarurligini, maxfiylik siyosatida koʻrsatilganini va doʻkondagi maʼlumotlar xavfsizligi "
        "deklaratsiyasida aks etganini tasdiqlang. Yuborilayotgan maʼlumotni kamaytiring: apparat "
        "identifikatori yoki aniq joylashuv oʻrniga taxminiy qiymat, har bir oʻrnatish uchun alohida "
        "identifikator yoki qurilmaning oʻzida qayta ishlashni afzal koʻring.",
    ),
    "P02_PERMISSION_UNUSED": (
        "Eʼlon qilingan ruxsat kodda ishlatilmaydi",
        "Manifestda xavfli ruxsat soʻralgan, lekin ilova bytecode'ida u himoya qiladigan hech qanday API "
        "topilmadi. Ruxsat hech qanday funksiya unga bogʻliq boʻlmagan holda hujum yuzasini va rozilik "
        "soʻrovini kengaytiradi. Native kod, refleksiya va dinamik yuklanadigan kod bu tahlilga "
        "koʻrinmaydi, shuning uchun bu natija ortiqcha eʼlon qilinganining isboti emas, dalilidir.",
        "Ruxsatni manifestdan olib tashlang. Agar uni ulangan SDK talab qilsa, qaysi biri ekanini va u "
        "hali kerakligini aniqlang; tools:node=\"remove\" kutubxona sizning nomingizdan eʼlon qilgan "
        "ruxsatni olib tashlashi mumkin.",
    ),
    "P03_SENSITIVE_API_NO_EGRESS": (
        "Shaxsiy maʼlumot API'si ishlatilgan, tashqariga chiqish yoʻli topilmadi",
        "Shaxsiy maʼlumotlar API'si chaqiriladi va kirish nuqtasidan yetib boriladi, lekin uning natijasidan "
        "tashqariga chiqish kanaligacha yoʻl topilmadi. Bu mahalliy ishlatiladigan maʼlumot uchun kutilgan "
        "holat; muammo boʻlgani uchun emas, ruxsatlar roʻyxati toʻliq boʻlishi uchun yozib olingan.",
        "Harakat talab qilinmaydi. Tekshiruvchi ilova qaysi maxfiy API'lardan foydalanishini koʻrib, har "
        "birining foydalanuvchi kutadigan maqsadi borligini tasdiqlashi uchun roʻyxatga kiritilgan.",
    ),
    "P04_SENSITIVE_DATA_IN_LOG": (
        "Shaxsiy maʼlumot tizim jurnaliga yozilmoqda",
        "Maxfiy qiymat Android jurnaliga yetib boradi. API 16 dan boshlab jurnalni boshqa oddiy ilovalar "
        "oʻqiy olmaydi, lekin u xato hisobotlari, ADB ga ega har kim, jurnallarni biriktiradigan "
        "crash-hisobot SDK'lari va root qilingan qurilmada READ_LOGS ruxsatiga ega ilova tomonidan "
        "yigʻiladi. Jurnalga yozish buyruqlari ham dasturchilar kutganidan ancha koʻp hollarda reliz "
        "buildlarida qolib ketadi.",
        "Jurnalga yozishni olib tashlang yoki build vaqtida oʻchiring — BuildConfig.DEBUG bilan cheklang "
        "yoki ProGuard/R8 yordamida reliz buildlarida android.util.Log chaqiruvlarini olib tashlang.",
    ),
    "P05_SDK_DATA_COLLECTION": (
        "Shaxsiy maʼlumot uchinchi tomon analitika SDK'siga uzatilmoqda",
        "Maxfiy qiymat analitika, atributsiya yoki crash-hisobot SDK'siga uzatiladi va u maʼlumotni "
        "ilovaning emas, oʻz shartlari asosida uchinchi tomonga yuboradi. Bu mobil ilovalarda eng koʻp "
        "yashiriladigan maʼlumot oqimi va doʻkon deklaratsiyasida bunga SDK sotuvchisi emas, ilova "
        "nashriyotchisi javobgar.",
        "SDK doʻkondagi maʼlumotlar xavfsizligi formasida va maxfiylik siyosatida koʻrsatilganini hamda "
        "qonuniy asos bilan qamrab olinganini tasdiqlang. Unga apparat yoki foydalanuvchi identifikatorlarini "
        "uzatishni toʻxtating: SDK ning oʻz qayta oʻrnatiladigan identifikatoridan foydalaning yoki "
        "foydalanuvchi rozilik bermaguncha yigʻishni oʻchiring.",
    ),

    # E2 — kod shablonlari (YAML qoida paketlari)
    "W01_JS_ENABLED_WITH_BRIDGE": (
        "WebView yuklangan kontentga JavaScript interfeysini ochadi",
        "WebView da JavaScript yoqilgan va addJavascriptInterface orqali Java obyekti JavaScript ga "
        "berilgan. WebView yuklaydigan istalgan sahifa — shu jumladan qayta yoʻnaltirish yoki "
        "joylashtirilgan freym orqali kelgani — ochilgan obyektning @JavascriptInterface metodlarini "
        "chaqira oladi: bu hujumchi boshqaradigan skript ilova kodiga kirishi demakdir.",
        "Toʻliq nazoratingizda boʻlmagan kontent uchun addJavascriptInterface dan voz keching. Agar "
        "koʻprik zarur boʻlsa, faqat ishonchli, pinlangan HTTPS kontentini yuklang, faqat kerakli "
        "metodlarni @JavascriptInterface bilan belgilang va minSdkVersion ni 17 yoki undan yuqori qiling.",
    ),
    "W02_FILE_ACCESS_WITH_JS": (
        "WebView JavaScript yoqilgan holda fayl tizimiga kirishga ruxsat beradi",
        "WebView JavaScript ni yoqadi va fayllarga kirishni ochiq qoldiradi "
        "(setAllowUniversalAccessFromFileURLs yoki setAllowFileAccessFromFileURLs true). file:// "
        "manzilidan ishlayotgan skript ilovaning boshqa fayllarini oʻqishi mumkin boʻlib, bu mahalliy "
        "fayllarning oshkor boʻlishiga olib keladi.",
        "setAllowFileAccessFromFileURLs(false) va setAllowUniversalAccessFromFileURLs(false) qiling, "
        "fayl yuklash zarur boʻlmasa setAllowFileAccess(false) ham qiling. Paketdagi kontent uchun "
        "WebViewAssetLoader dan foydalaning.",
    ),
    "W03_IGNORE_SSL_ERRORS": (
        "WebView TLS sertifikat xatolarini eʼtiborsiz qoldiradi",
        "WebViewClient onReceivedSslError metodini faqat proceed() chaqiradigan boʻsh tana bilan qayta "
        "aniqlaydi, shuning uchun WebView sertifikati tekshiruvdan oʻtmagan sahifani ham yuklaydi. Bu "
        "WebView yuklaydigan hamma narsa uchun transport xavfsizligini buzadi.",
        "onReceivedSslError ni olib tashlang yoki notoʻgʻri sertifikatda handler.cancel() chaqiring. "
        "proceed() ni hech qachon shartsiz chaqirmang. Agar muayyan sertifikatga ishonish kerak boʻlsa, "
        "barcha xatolarni qabul qilish oʻrniga uni aniq pinlang.",
    ),
    "W04_DEBUG_WEBVIEW_ENABLED": (
        "WebView kontentini debug qilish yoqilgan",
        "setWebContentsDebuggingEnabled(true) WebView ni mahalliy soket orqali Chrome DevTools ga ochadi. "
        "Reliz buildida bu WebView ning DOM, mahalliy xotira va JavaScript kontekstini oshkor qiladi.",
        "setWebContentsDebuggingEnabled ni BuildConfig.DEBUG bilan cheklang yoki reliz buildidan butunlay "
        "olib tashlang.",
    ),
    "P01_WORLD_READABLE_PREFS": (
        "Sozlamalar dunyoga ochiq rejimda yaratilgan",
        "getSharedPreferences yoki openFileOutput MODE_WORLD_READABLE (1) yoki MODE_WORLD_WRITEABLE (2) "
        "bilan chaqirilgan. Bu rejimlar faylni qurilmadagi istalgan boshqa ilovaga oʻqish yoki yozish "
        "imkonini beradi, shuning uchun unda saqlangan tokenlar va identifikatorlar ilovalar aro boʻlinadi.",
        "MODE_PRIVATE (0) dan foydalaning. Boshqa ilova bilan ataylab boʻlishiladigan maʼlumot uchun "
        "dunyoga ochiq fayl emas, aniq ruxsatli ContentProvider ishlating.",
    ),
    "P02_DYNAMIC_CODE_LOADING": (
        "Ilova ish vaqtida kod yuklaydi",
        "Ilova DexClassLoader yoki PathClassLoader quradi, shuning uchun tahlil qilingan DEX dan tashqaridagi "
        "kod ish vaqtida yuklanadi va bajariladi. Bajariladigan kod tahlil qilingan yoki imzolangan kod emas: "
        "agar yuklanadigan faylni almashtirish mumkin boʻlsa, bu ixtiyoriy kod bajarilishiga aylanadi.",
        "APK dan tashqaridan kod yuklashdan voz keching. Agar plagin mexanizmi kerak boʻlsa, faqat oʻzingiz "
        "nazorat qiladigan ichki xotiradan yuklang va yuklashdan oldin fayl imzosini tekshiring.",
    ),
    "P03_RUNTIME_EXEC": (
        "Ilova tashqi buyruqni bajaradi",
        "Runtime.exec yoki ProcessBuilder tashqi jarayonni ishga tushirish uchun ishlatilgan. Android da bu "
        "deyarli har doim shell buyrugʻini bajarish urinishi boʻlib, buyruq satrining biror qismi kirishdan "
        "olinsa, bu buyruq inyeksiyasidir. Koʻpincha bu root-aniqlash yoki tahlilga qarshi kodni bildiradi.",
        "Shell chaqiruvlarini vazifa uchun moʻljallangan platforma API si bilan almashtiring. Jarayon zarur "
        "boʻlsa, buyruqni hech qachon dinamik kirishdan qurmang va argumentlarni bitta satr emas, massiv "
        "sifatida uzating.",
    ),
    "P04_EXTERNAL_STORAGE_WRITE": (
        "Ilova umumiy tashqi xotiraga yozadi",
        "Ilova umumiy tashqi xotira papkasini oladi (getExternalStorageDirectory / "
        "getExternalStoragePublicDirectory). U yerdagi fayllar xotiraga kirish huquqi boʻlgan har qanday "
        "ilovaga ochiq va ilova oʻchirilgandan keyin ham saqlanib qoladi. Bu — koʻrib chiqiladigan belgi, "
        "oʻz-oʻzidan oshkor boʻlish isboti emas.",
        "Shaxsiy maʼlumotni ichki xotirada (getFilesDir) yoki ilovaga xos tashqi xotirada "
        "(getExternalFilesDir) saqlang. Umumiy xotirani foydalanuvchi boshqa ilovalar koʻrishini kutadigan "
        "media fayllar uchun qoldiring.",
    ),
    "P05_INSTALL_PACKAGES_INTENT": (
        "Ilova tekshirilmagan manbadan paket oʻrnatadi",
        "Ilova APK uchun ACTION_INSTALL_PACKAGE intenti quradi yoki PackageInstaller ni chaqiradi, bu "
        "foydalanuvchini boshqa ilovani oʻrnatishga undaydi. Agar oʻrnatiladigan faylga hujumchi taʼsir qila "
        "olsa, bu zararli dastur yetkazish yoʻli boʻladi.",
        "Foydalanuvchilarni Play Store ga yoʻnaltirishni afzal koʻring. APK oʻrnatish zarur boʻlsa, uni "
        "pinlangan HTTPS orqali ichki xotiraga yuklang va oʻrnatuvchini chaqirishdan oldin imzosini tekshiring.",
    ),
    "P06_SQL_IN_CONTENT_PROVIDER": (
        "ContentProvider boshqa ilovalardan yetib keladigan xom SQL quradi",
        "Sinf android.content.ContentProvider ni meros oladi va SQLiteDatabase.rawQuery yoki execSQL ni "
        "chaqiradi. ContentProvider'ning query() va update() metodlari — qurilmadagi boshqa ilovalar "
        "bilan ilovaning chegarasi. SQL kiruvchi selection yoki selectionArgs'dan satrni birlashtirish "
        "orqali tuzilsa, boshqa ilova URI soʻrovini maxsus tuzib SQL injection qila oladi. Bu chaqiruvlar "
        "oʻzi injection isboti emas, lekin har bir bunday provider parametrlashtirish uchun tekshirilishi "
        "shart: chunki sink ilovadan tashqaridan yetib keladi.",
        "rawQuery oʻrniga parametrlashtirilgan selectionArgs bilan query() dan foydalaning, "
        "SQLiteQueryBuilder'ni setStrict yoki setProjectionMap bilan chaqiruvchi tanlovini cheklash "
        "uchun ishlating, va selection boʻlaklarini SQL satriga hech qachon birlashtirmang. Agar "
        "ContentProvider boshqa ilovalarga ochiq boʻlmasligi kerak boʻlsa, manifestda "
        "android:exported=\"false\" ni oʻrnating.",
    ),
}

# -- engines: engine_id -> (name, what it checks) -----------------------------
ENGINES: dict[str, tuple[str, str]] = {
    "E1_MANIFEST": ("Manifest va sozlamalar",
                    "Debug buildlar, zaxira nusxalar, shifrlanmagan trafik va boshqa ilovalar "
                    "murojaat qila oladigan komponentlar."),
    "E6_SIGNATURE": ("Imzo va yaxlitlik",
                     "Imzo sxemasi, debug sertifikatlari va zaif imzo kalitlari."),
    "E5_SECRETS": ("Maxfiy kalitlar",
                   "Paketda qolib ketgan API kalitlari, tokenlar, yopiq kalitlar va maʼlumotlar bazasi "
                   "parollari."),
    "E2_CODE_PATTERN": ("Kod shablonlari",
                        "Xavfli API chaqiruvlari: JavaScript yoqilgan WebView koʻpriklari, dunyoga ochiq "
                        "fayllar, ish vaqtida kod yuklash va tashqi buyruq bajarish. Qoidalar YAML paketda."),
    "E4_CRYPTO": ("Kriptografiya xatolari",
                  "Buzilgan xeshlar, ECB rejimi, kodga yozilgan kalitlar va har qanday sertifikatni qabul "
                  "qiladigan tekshiruvlar."),
    "E3_PRIVACY_FLOW": ("Shaxsiy maʼlumotlar oqimi",
                        "Shaxsiy maʼlumot oʻqilgan joyidan qurilmani tark etgan joyigacha kuzatiladi."),
}

# -- privacy-flow catalogue labels --------------------------------------------
SOURCES: dict[str, str] = {
    "LOCATION_LAST_KNOWN": "qurilmaning oxirgi maʼlum joylashuvi",
    "LOCATION_UPDATES": "uzluksiz joylashuv yangilanishlari",
    "LOCATION_LATITUDE": "joylashuv kengligi",
    "LOCATION_LONGITUDE": "joylashuv uzunligi",
    "LOCATION_FUSED": "birlashtirilgan joylashuv provayderi",
    "DEVICE_ID_IMEI": "IMEI (qurilma identifikatori)",
    "DEVICE_ID_IMEI_NEW": "IMEI",
    "DEVICE_SUBSCRIBER_ID": "IMSI (abonent identifikatori)",
    "DEVICE_SIM_SERIAL": "SIM karta seriya raqami",
    "DEVICE_PHONE_NUMBER": "qurilmaning telefon raqami",
    "ANDROID_ID": "ANDROID_ID qiymati",
    "MAC_ADDRESS": "Wi-Fi MAC manzili",
    "ADVERTISING_ID": "reklama identifikatori",
    "CONTENT_RESOLVER_QUERY": "kontaktlar, SMS, qoʻngʻiroqlar yoki kalendar soʻrovi",
    "ACCOUNTS": "qurilmadagi hisoblar",
    "ACCOUNTS_BY_TYPE": "qurilmadagi hisoblar",
    "CLIPBOARD": "almashish buferi tarkibi",
    "INSTALLED_PACKAGES": "oʻrnatilgan ilovalar roʻyxati",
    "INSTALLED_APPLICATIONS": "oʻrnatilgan ilovalar roʻyxati",
    "RUNNING_TASKS": "ishlayotgan jarayonlar",
    "AUDIO_RECORD": "mikrofon ovozi",
    "MEDIA_RECORDER_START": "media yozuvi",
    "CAMERA_TAKE_PICTURE": "kamera surati",
    "SENSOR_EVENT": "sensor maʼlumotlari",
    "WIFI_SCAN": "yaqin atrofdagi Wi-Fi tarmoqlari",
    "BLUETOOTH_BONDED": "juftlangan Bluetooth qurilmalari",
    "SHARED_PREFS_READ": "saqlangan sozlama qiymati",
    "EXTERNAL_STORAGE_DIR": "tashqi xotira yoʻli",
}
SINKS: dict[str, str] = {
    "URL_OPEN_CONNECTION": "HTTP(S) ulanish",
    "URL_CTOR": "URL manzili",
    "URI_PARSE": "URI manzili",
    "OUTPUT_STREAM_WRITE": "chiqish oqimi",
    "OKHTTP_REQUEST_URL": "OkHttp soʻrov manzili",
    "OKHTTP_BODY_CREATE": "OkHttp soʻrov tanasi",
    "OKHTTP_ADD_HEADER": "OkHttp soʻrov sarlavhasi",
    "HTTP_SET_REQUEST_PROPERTY": "HTTP soʻrov sarlavhasi",
    "SOCKET_OUTPUT": "tarmoq soketi",
    "VOLLEY_REQUEST": "Volley soʻrovi",
    "WEBVIEW_LOAD_URL": "WebView'da ochiladigan sahifa",
    "WEBVIEW_POST_URL": "WebView POST soʻrovi",
    "WEBVIEW_EVAL_JS": "WebView JavaScript kodi",
    "LOG_D": "Android jurnali",
    "LOG_I": "Android jurnali",
    "LOG_V": "Android jurnali",
    "LOG_W": "Android jurnali",
    "LOG_E": "Android jurnali",
    "PRINTLN": "standart chiqish",
    "SMS_SEND_TEXT": "chiquvchi SMS",
    "SMS_SEND_DATA": "chiquvchi SMS",
    "FILE_OUTPUT_WRITE": "fayl",
    "FILE_WRITER_WRITE": "fayl",
    "PREFS_PUT_STRING": "ilova sozlamalari",
    "SQLITE_EXEC": "SQL soʻrovi",
    "INTENT_PUT_EXTRA": "intent maʼlumoti",
    "START_ACTIVITY": "boshqa ekranni ochish",
    "SEND_BROADCAST": "broadcast xabari",
    "CLIPBOARD_SET": "almashish buferi",
    "FIREBASE_LOG_EVENT": "Firebase Analytics hodisasi",
    "FIREBASE_SET_USER_PROPERTY": "Firebase Analytics foydalanuvchi xususiyati",
    "CRASHLYTICS_LOG": "Crashlytics jurnali",
    "APPSFLYER_TRACK": "AppsFlyer hodisasi",
    "AMPLITUDE_TRACK": "Amplitude hodisasi",
    "MIXPANEL_TRACK": "Mixpanel hodisasi",
}
CHANNELS: dict[str, str] = {
    "NETWORK": "tarmoq orqali yuboriladi",
    "LOG": "tizim jurnaliga yoziladi",
    "SMS": "SMS orqali yuboriladi",
    "FILE": "xotiraga yoziladi",
    "IPC": "boshqa ilovaga uzatiladi",
    "WEBVIEW": "WebView'ga yuklanadi",
    "CLIPBOARD": "almashish buferiga qoʻyiladi",
    "ANALYTICS": "analitika SDK'siga uzatiladi",
}

# -- secrets catalogue: pattern_id -> (name, how to rotate) -------------------
PATTERNS: dict[str, tuple[str, str]] = {
    "AWS_ACCESS_KEY_ID": ("AWS kirish kaliti ID'si",
        "IAM da kalitni oʻchiring, keyin ilovaga kalit joylashtirish oʻrniga STS yoki Cognito orqali "
        "qisqa muddatli hisob maʼlumotlarini bering."),
    "AWS_SECRET_ACCESS_KEY": ("AWS maxfiy kirish kaliti",
        "IAM da kalit juftini darhol oʻchiring va CloudTrail'da undan foydalanilganini tekshiring."),
    "GOOGLE_API_KEY": ("Google API kaliti",
        "Ilovaga joylashtirilgan Google API kalitini sir saqlab boʻlmaydi. Kalitni paket nomi va SHA-1 "
        "imzosi bilan cheklang va faqat kerakli API'larga ruxsat bering."),
    "GOOGLE_OAUTH_CLIENT_SECRET": ("Google OAuth mijoz siri",
        "Mijoz sirini almashtiring. Oʻrnatiladigan ilovaning OAuth mijozida sir boʻlmasligi kerak; PKCE "
        "dan foydalaning."),
    "FIREBASE_CLOUD_MESSAGING_SERVER_KEY": ("Firebase Cloud Messaging server kaliti",
        "Server kaliti ilovaning barcha foydalanuvchilariga bildirishnoma yuborishga imkon beradi. Uni "
        "Firebase konsolida almashtiring va yuborishni oʻz serveringizga oʻtkazing."),
    "FIREBASE_DATABASE_URL": ("Firebase Realtime Database manzili",
        "Bu oʻz-oʻzidan sir emas. Bazaning xavfsizlik qoidalari autentifikatsiyasiz oʻqish va yozishni rad "
        "etishini tekshiring: ochiq qoldirilgan Firebase bazasi maʼlumotlar sizib chiqishining keng "
        "tarqalgan sababi."),
    "SLACK_TOKEN": ("Slack API tokeni", "Slack ilova sozlamalarida tokenni bekor qiling."),
    "SLACK_WEBHOOK": ("Slack webhook manzili",
        "Webhook'ni oʻchiring: URL ga ega har kim kanalga xabar yubora oladi."),
    "STRIPE_LIVE_SECRET_KEY": ("Stripe maxfiy kaliti (jonli)",
        "Stripe panelida kalitni darhol almashtiring. Maxfiy kalit hisobdan toʻlov va qaytarishlarni "
        "amalga oshirishga imkon beradi."),
    "STRIPE_PUBLISHABLE_KEY": ("Stripe ochiq kaliti",
        "Ochiq kalitlar ochiq boʻlishi uchun moʻljallangan. Faqat yonida maxfiy kalit yoʻqligini tasdiqlash "
        "uchun yozib olingan."),
    "TWILIO_API_KEY": ("Twilio API kaliti yoki hisob SID'si",
        "Twilio konsolida hisob maʼlumotini almashtiring va SMS hamda qoʻngʻiroqlarni serveringiz orqasiga "
        "oʻtkazing."),
    "GITHUB_TOKEN": ("GitHub kirish tokeni",
        "GitHub dasturchi sozlamalarida tokenni bekor qiling va repozitoriylarga kirishni tekshiring."),
    "GITLAB_TOKEN": ("GitLab shaxsiy kirish tokeni",
        "GitLab kirish tokenlari sozlamalarida tokenni bekor qiling."),
    "SENDGRID_API_KEY": ("SendGrid API kaliti",
        "SendGrid'da kalitni oʻchiring va xatlarni faqat oʻz serveringizdan yuboring."),
    "MAILGUN_API_KEY": ("Mailgun API kaliti", "Mailgun panelida kalitni almashtiring."),
    "OPENAI_API_KEY": ("OpenAI API kaliti",
        "OpenAI panelida kalitni bekor qiling va model chaqiruvlarini oʻz serveringiz orqali yuboring."),
    "ANTHROPIC_API_KEY": ("Anthropic API kaliti",
        "Anthropic konsolida kalitni bekor qiling va model chaqiruvlarini oʻz serveringiz orqali yuboring."),
    "AZURE_STORAGE_CONNECTION_STRING": ("Azure Storage ulanish satri",
        "Storage hisobi kalitlarini almashtiring va qisqa muddatli SAS tokenlariga oʻting."),
    "JDBC_CREDENTIALS": ("Parolli maʼlumotlar bazasi ulanish satri",
        "Mobil ilovada maʼlumotlar bazasi paroli hech qachon boʻlmasligi kerak: bazaga istalgan qurilmadan "
        "toʻgʻridan-toʻgʻri ulanish mumkin. Barcha murojaatlarni autentifikatsiyalangan API orqasiga "
        "oʻtkazing va parolni almashtiring."),
    "BASIC_AUTH_URL": ("Hisob maʼlumoti joylashtirilgan HTTP manzil",
        "URL ichidagi hisob maʼlumotlarini olib tashlang va almashtiring: URL'lar proksilar, xato "
        "hisobotchilari va brauzer tarixi tomonidan yozib olinadi."),
    "PRIVATE_KEY_BLOCK": ("Yopiq kalit",
        "Kalitni buzilgan deb hisoblang: uni bekor qiling va qayta chiqaring. Yopiq kalitlar tarqatiladigan "
        "paket ichida hech qachon boʻlmasligi kerak."),
    "JSON_WEB_TOKEN": ("JSON Web Token",
        "Agar token faol sessiya yoki xizmat tokeni boʻlsa, uni bekor qiling. Kodga yozilgan JWT odatda "
        "uzoq muddatli xizmat hisob maʼlumotini bildiradi."),
    "GOOGLE_SERVICE_ACCOUNT": ("Google xizmat hisobi maʼlumotlari",
        "Google Cloud IAM da xizmat hisobi kalitini oʻchiring va undan foydalanilganini tekshiring. Xizmat "
        "hisoblari server darajasidagi huquqlarni beradi."),
    "ALGOLIA_ADMIN_KEY": ("Algolia administrator kaliti",
        "Mijozda faqat qidiruv kalitidan foydalaning va administrator kalitini almashtiring."),
    "GENERIC_ASSIGNED_SECRET": ("Maxfiy nomli oʻzgaruvchiga yozilgan qiymat",
        "Qiymatni koʻrib chiqing: agar u faol hisob maʼlumoti boʻlsa, almashtiring va serverga koʻchiring."),
}

# -- vocabulary ---------------------------------------------------------------
SEVERITY = {"CRITICAL": "Kritik", "HIGH": "Yuqori", "MEDIUM": "Oʻrta", "LOW": "Past", "INFO": "Maʼlumot"}
CONFIDENCE = {"HIGH": "yuqori", "MEDIUM": "oʻrta", "LOW": "past"}
GRADE_MEANING = {
    "A": "Jiddiy topilmalar yoʻq",
    "B": "Kichik kamchiliklar",
    "C": "Tuzatishga arziydigan kamchiliklar",
    "D": "Jiddiy kamchiliklar",
    "F": "Kritik kamchiliklar",
}
RUN_STATUS = {
    "PENDING": "kutilmoqda", "RUNNING": "bajarilmoqda", "SUCCEEDED": "bajarildi",
    "FAILED": "xato bilan tugadi", "SKIPPED": "oʻtkazib yuborildi", "TIMED_OUT": "vaqti tugadi",
}
ENVELOPE = {
    "NO_DEX": "Paketda Dalvik kodi yoʻq, shuning uchun kod tekshiruvlari ishlamadi.",
    "NATIVE_CODE_PRESENT": "Native kutubxonalar bor. Ularning kodi tahlil qilinmaydi.",
    "DYNAMIC_LOADING": "Kod ish vaqtida yuklanadi va tahlil qilingandan farq qilishi mumkin.",
    "REFLECTION_USED": "Refleksiya ayrim chaqiruvlarni chaqiruvlar grafigidan yashiradi.",
    "OBFUSCATED": "Kod obfuskatsiya qilingan, shuning uchun nomga asoslangan tekshiruvlar oʻchirildi.",
    "MULTIDEX": "Kod bir nechta DEX fayllarga boʻlingan.",
    "DECOMPILATION_PARTIAL": "Ayrim klasslarni Java ga dekompilyatsiya qilib boʻlmadi.",
    "DECOMPILATION_FAILED": "Java ga dekompilyatsiya muvaffaqiyatsiz tugadi. Topilmalarga taʼsir qilmaydi.",
    "DECOMPILATION_SKIPPED": "Java ga dekompilyatsiya qilinmadi. Dalillar bytecode koʻrinishida.",
    "ENGINE_FAILED": "Kamida bitta tekshiruv oxirigacha bajarilmadi.",
}

# -- AI triage layer ----------------------------------------------------------
# The verdict is the AI's opinion of the rule, not a severity. Worded so a reader
# cannot mistake it for the analyser's own judgement.
AI_VERDICT = {
    "TRUE_POSITIVE": "Haqiqiy topilma",
    "LIKELY_TRUE": "Ehtimol haqiqiy",
    "UNCERTAIN": "Aniq emas",
    "LIKELY_FALSE": "Ehtimol soxta",
    "FALSE_POSITIVE": "Soxta topilma",
}
AI_VERDICT_HINT = {
    "TRUE_POSITIVE": "Dalil qoida aytganini toʻliq tasdiqlaydi.",
    "LIKELY_TRUE": "Dalil qoidani tasdiqlaydi, lekin ayrim tafsilotlar yetishmaydi.",
    "UNCERTAIN": "Mavjud dalil bilan hal qilib boʻlmaydi.",
    "LIKELY_FALSE": "Dalil qoida aytganiga mos kelmaydi.",
    "FALSE_POSITIVE": "Bu qoida xato ishga tushgan.",
}
AI_RUN_STATUS = {
    "DISABLED": "oʻchirilgan",
    "SUCCEEDED": "bajarildi",
    "DEGRADED": "zaxira provayder bilan bajarildi",
    "PARTIAL": "qisman bajarildi",
    "FAILED": "bajarilmadi",
}
DATA_CATEGORY = {
    "LOCATION": "Joylashuv",
    "CONTACTS": "Kontaktlar",
    "SMS": "SMS xabarlar",
    "CALL_LOG": "Qoʻngʻiroqlar tarixi",
    "CALENDAR": "Kalendar",
    "CAMERA": "Kamera",
    "MICROPHONE": "Mikrofon",
    "DEVICE_ID": "Qurilma identifikatorlari",
    "ACCOUNTS": "Qurilmadagi hisoblar",
    "CLIPBOARD": "Almashish buferi",
    "STORAGE": "Xotiradagi fayllar",
    "FILES": "Fayllar",
    "INSTALLED_APPS": "Oʻrnatilgan ilovalar roʻyxati",
    "SENSORS": "Sensorlar",
    "BLUETOOTH": "Bluetooth",
    "WIFI": "Wi-Fi tarmoqlari",
    "CREDENTIALS": "Hisob maʼlumotlari",
    "BIOMETRIC": "Biometrik maʼlumotlar",
}
