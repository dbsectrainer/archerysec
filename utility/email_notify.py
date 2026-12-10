from django.conf import settings
from django.core.mail import send_mail

from archerysettings.models import EmailDb


def email_sch_notify(subject, message, organization):
    to_mail = ""
    if organization is None:
        raise ValueError("email_sch_notify requires an organization")
    all_email = EmailDb.objects.filter(organization=organization)
    for email in all_email:
        to_mail = email.recipient_list

    if not to_mail:
        return False
    email_from = settings.EMAIL_HOST_USER
    recipient_list = [to_mail]
    try:
        send_mail(subject, message, email_from, recipient_list)
        return True
    except Exception as e:
        print(e)
        return False
