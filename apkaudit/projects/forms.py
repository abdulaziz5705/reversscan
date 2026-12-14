from django import forms

from .models import AuthorisationBasis, Project


class UploadForm(forms.Form):
    apk = forms.FileField(
        label="APK fayl",
        # `accept` filters the OS file picker to Android packages, so a user does
        # not pick a PDF or a Word file by mistake. It is a convenience, not a
        # security control — the server validates the extension and the content
        # regardless (see services/intake.py).
        widget=forms.ClearableFileInput(attrs={"accept": ".apk,.apks,.xapk"}),
        error_messages={"required": "Tahlil qilish uchun APK faylni tanlang."},
    )
    project = forms.ModelChoiceField(queryset=Project.objects.none(), required=False,
                                     empty_label="(loyihasiz)")
    # Open-access demo: these fields have sensible defaults and are no longer
    # shown in the UI. The backend still records a basis for every scan, so the
    # audit trail is unchanged — just no longer asked at upload time.
    authorisation_basis = forms.ChoiceField(
        choices=AuthorisationBasis.choices, required=False,
        initial=AuthorisationBasis.RESEARCH,
    )
    authorisation_note = forms.CharField(required=False, max_length=500)
    attest = forms.BooleanField(required=False, initial=True)
    # Decompile is OFF by default: a scan without JADX takes a few seconds; with
    # it, 1–2 minutes on a typical APK. Check the box only when you want to read
    # the decompiled Java in finding evidence.
    decompile = forms.BooleanField(required=False, initial=False,
                                   label="Java ga dekompilyatsiya qilish")
    # AI audit: the model reads the decompiled code against the 60-rule catalogue
    # and proposes its own findings. Needs decompiled source, so the view forces
    # decompile on when this is checked.
    ai_audit = forms.BooleanField(
        required=False, initial=False,
        label="AI tahlili (Gemini) — kodni oʻqib, 60 qoida boʻyicha oʻzi tekshiradi")

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        if user is not None:
            self.fields["project"].queryset = Project.objects.for_user(user)

    def clean_apk(self):
        f = self.cleaned_data["apk"]
        name = (f.name or "").lower()
        if not name.endswith((".apk", ".apks", ".xapk")):
            raise forms.ValidationError("Faqat .apk fayllar qabul qilinadi.")
        return f
