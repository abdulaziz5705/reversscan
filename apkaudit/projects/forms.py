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
    authorisation_basis = forms.ChoiceField(
        choices=AuthorisationBasis.choices, label="Tahlil qilishga asos",
        error_messages={"required": "Ilovani nima asosda tahlil qilayotganingizni tanlang."},
    )
    authorisation_note = forms.CharField(
        required=False, max_length=500,
        widget=forms.TextInput(attrs={"placeholder": "masalan: 14-mustaqil ish, shartnoma raqami"}),
        label="Izoh",
    )
    attest = forms.BooleanField(
        label="Men bu ilovani tahlil qilishga haqliman",
        error_messages={"required": "Davom etish uchun bayonotni tasdiqlang."},
    )
    decompile = forms.BooleanField(required=False, initial=True,
                                   label="Java ga dekompilyatsiya qilish")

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
