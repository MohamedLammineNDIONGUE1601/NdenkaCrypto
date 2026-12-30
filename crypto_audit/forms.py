from django import forms

MAX_CODE_BYTES = 1_000_000
MAX_CERT_BYTES = 500_000
MAX_TRACES_BYTES = 20_000_000


def _read_text(upload):
    return upload.read().decode("utf-8", errors="replace")


class CodeForm(forms.Form):
    name = forms.CharField(label="Nom (facultatif)", required=False, max_length=120)
    code = forms.CharField(label="Code à auditer", required=False, strip=False,
                           widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}))
    file = forms.FileField(label="ou un fichier source", required=False)

    def clean(self):
        data = super().clean()
        upload = data.get("file")
        if not data.get("code") and not upload:
            raise forms.ValidationError("Collez du code ou envoyez un fichier.")
        if upload and upload.size > MAX_CODE_BYTES:
            raise forms.ValidationError("Fichier trop volumineux (1 Mo maximum).")
        return data

    def get_text(self):
        upload = self.cleaned_data.get("file")
        return _read_text(upload) if upload else self.cleaned_data["code"]


class CertForm(forms.Form):
    name = forms.CharField(label="Nom (facultatif)", required=False, max_length=120)
    pem = forms.CharField(label="Certificat(s) PEM", required=False, strip=False,
                          widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}))
    file = forms.FileField(label="ou un fichier .pem / .crt", required=False)

    def clean(self):
        data = super().clean()
        upload = data.get("file")
        if not data.get("pem") and not upload:
            raise forms.ValidationError("Collez un certificat PEM ou envoyez un fichier.")
        if upload and upload.size > MAX_CERT_BYTES:
            raise forms.ValidationError("Fichier trop volumineux (500 Ko maximum).")
        return data

    def get_bytes(self):
        upload = self.cleaned_data.get("file")
        return upload.read() if upload else self.cleaned_data["pem"].encode("utf-8")


class TvlaForm(forms.Form):
    name = forms.CharField(label="Nom (facultatif)", required=False, max_length=120)
    file = forms.FileField(label="Traces CSV (étiquette, échantillons…)")
    threshold = forms.FloatField(label="Seuil |t|", initial=4.5, min_value=1.0, max_value=20.0)

    def clean_file(self):
        upload = self.cleaned_data["file"]
        if upload.size > MAX_TRACES_BYTES:
            raise forms.ValidationError("Fichier trop volumineux (20 Mo maximum).")
        return upload

    def get_text(self):
        return _read_text(self.cleaned_data["file"])
