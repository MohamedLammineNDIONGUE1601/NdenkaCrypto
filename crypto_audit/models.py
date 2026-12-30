from django.db import models


class Report(models.Model):
    KIND_CODE = "code"
    KIND_CERT = "cert"
    KIND_TVLA = "tvla"
    KIND_CHOICES = [
        (KIND_CODE, "Audit de code"),
        (KIND_CERT, "Analyse de certificats"),
        (KIND_TVLA, "Fuite par canaux auxiliaires (TVLA)"),
    ]

    kind = models.CharField(max_length=8, choices=KIND_CHOICES)
    title = models.CharField(max_length=160)
    score = models.IntegerField(null=True, blank=True)
    data = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_kind_display()} : {self.title}"
