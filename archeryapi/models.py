# -*- coding: utf-8 -*-
#                    _
#     /\            | |
#    /  \   _ __ ___| |__   ___ _ __ _   _
#   / /\ \ | '__/ __| '_ \ / _ \ '__| | | |
#  / ____ \| | | (__| | | |  __/ |  | |_| |
# /_/    \_\_|  \___|_| |_|\___|_|   \__, |
#                                     __/ |
#                                    |___/
# Copyright (C) 2017 Anand Tiwari
#
# Twitter: @anandtiwarics
#
# This file is part of ArcherySec Project.
import uuid

from django.conf import settings
from django.db import models

from user_management.models import Organization, UserProfile

# Create your models here.


class OrgAPIKey(models.Model):
    """Class for Organization API Keys Model"""

    class Meta:
        db_table = "org_apikey"
        verbose_name_plural = "Organization API Keys"

    uu_id = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    api_key = models.CharField(
        max_length=255,
        blank=True,
        help_text="Legacy plaintext key. New keys leave this empty.",
    )
    key_hash = models.CharField(max_length=64, blank=True, db_index=True)
    prefix = models.CharField(max_length=16, blank=True)
    name = models.CharField(max_length=255, null=True)
    created_time = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        UserProfile, related_name="key_creator", on_delete=models.SET_NULL, null=True
    )
    is_active = models.BooleanField(default=True)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, default=1)
    scopes = models.JSONField(
        default=list,
        blank=True,
        help_text="Optional list of scopes. Empty means legacy full access.",
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
