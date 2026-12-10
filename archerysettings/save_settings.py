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
# Email:   anandtiwarics@gmail.com
# Twitter: @anandtiwarics
#
# This file is part of ArcherySec Project.

"""Author: Anand Tiwari """

import json
import uuid


from archerysettings.models import (ArachniSettingsDb, BurpSettingDb, EmailDb,
                                    NmapVulnersSettingDb, OpenvasSettingDb,
                                    ZapSettingsDb)


class SaveSettings:
    def __init__(self, setting_file, organization):
        if organization is None:
            raise ValueError("SaveSettings requires an organization")
        self.setting_file = setting_file
        self.organization = organization

    def nmap_vulners(self, enabled, version, online, timing):
        """
        Save NAMP Vulners Settings into setting file.
        :param enabled:
        :param version:
        :param online:
        :param timing:
        :return:
        """
        all_nv = NmapVulnersSettingDb.objects.filter(organization=self.organization)
        all_nv.delete()
        if timing > 5:
            timing = 5
        elif timing < 0:
            timing = 0

        save_nv_settings = NmapVulnersSettingDb(
            enabled=enabled,
            version=version,
            online=online,
            timing=timing,
            organization=self.organization,
        )
        save_nv_settings.save()

    def save_zap_settings(self, apikey, zaphost, zaport, setting_id):
        """
        Save ZAP Settings into setting file.
        :param apikey:
        :param zaphost:
        :param zaport:
        :return:
        """
        all_zap = ZapSettingsDb.objects.filter(organization=self.organization)
        all_zap.delete()

        save_zapsettings = ZapSettingsDb(
            zap_url=zaphost,
            zap_api=apikey,
            zap_port=zaport,
            enabled=True,
            setting_id=setting_id,
            organization=self.organization,
        )
        save_zapsettings.save()

    def save_burp_settings(self, burphost, burport, burpapikey, setting_id):
        """
        Save Burp Settings into setting file.
        :param burphost:
        :param burport:
        :return:
        """

        all_burp = BurpSettingDb.objects.filter(organization=self.organization)
        all_burp.delete()

        save_burpsettings = BurpSettingDb(
            burp_url=burphost,
            burp_port=burport,
            burp_api_key=burpapikey,
            setting_id=setting_id,
            organization=self.organization,
        )
        save_burpsettings.save()

    def openvas_settings(
        self,
        openvas_host,
        openvas_port,
        openvas_enabled,
        openvas_user,
        openvas_password,
        setting_id,
    ):
        """
        Save OpenVAS Settings into Setting files.
        :param host:
        :param port:
        :param enabled:
        :param passwrod:
        :return:
        """
        openvas_settings = OpenvasSettingDb(
            host=openvas_host,
            port=openvas_port,
            enabled=openvas_enabled,
            user=openvas_user,
            password=openvas_password,
            setting_id=setting_id,
            organization=self.organization,
        )
        openvas_settings.save()
        try:
            with open(self.setting_file, "r+") as f:
                data = json.load(f)
                # Never write credentials to this JSON file. They live in the
                # encrypted OpenvasSettingDb row.
                data["open_vas_host"] = openvas_host
                data["open_vas_port"] = openvas_port
                data["open_vas_enabled"] = openvas_enabled
                f.seek(0)
                json.dump(data, f, indent=4)
                f.truncate()

        except Exception as e:
            return e
        return f.close()

    def save_email_settings(self, email_subject, email_from, email_to):
        """

        :param email_subject:
        :param email_from:
        :param email_to:
        :return:
        """

        try:
            with open(self.setting_file, "r+") as f:
                data = json.load(f)
                data["email_subject"] = email_subject
                data["from_email"] = email_from
                data["to_email"] = email_to
                f.seek(0)
                json.dump(data, f, indent=4)
                f.truncate()
        except Exception as e:
            return e
        return f.close()

    def save_arachni_settings(self, arachnihost, arachniport, arachniuser, arachnipass):
        """

        :param arachnihost:
        :param arachniport:
        :return:
        """
        all_arachni = ArachniSettingsDb.objects.filter(organization=self.organization)
        all_arachni.delete()

        save_arachnisettings = ArachniSettingsDb(
            arachni_url=arachnihost,
            arachni_port=arachniport,
            organization=self.organization,
        )
        save_arachnisettings.save()

    def email_settings(self, subject, message, recipient_list, setting_id):
        """

        :param arachnihost:
        :param arachniport:
        :return:
        """
        all_email = EmailDb.objects.filter(organization=self.organization)
        all_email.delete()

        save_emailsettings = EmailDb(
            subject=subject,
            message=message,
            setting_id=setting_id,
            recipient_list=recipient_list,
            organization=self.organization,
        )
        save_emailsettings.save()
