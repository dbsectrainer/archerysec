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

import json
import os
import threading
import time
import uuid
from datetime import datetime

import defusedxml.ElementTree as ET
from django.contrib import messages
from django.db.models import Q
from django.http import HttpResponseRedirect
from django.shortcuts import HttpResponse, render
from django.urls import reverse
from lxml import etree
from notifications.models import Notification
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import TemplateHTMLRenderer
from rest_framework.views import APIView

from projects.models import ProjectDb
from scanners.scanner_plugin.web_scanner import burp_plugin, zap_plugin
from user_management import permissions
from webscanners.models import (WebScansDb, cookie_db, excluded_db,
                                task_schedule_db)
from webscanners.zapscanner.views import launch_schudle_zap_scan


def error_404_view(request):
    return render(request, "error/404.html")


class DeleteNotify(APIView):
    renderer_classes = [TemplateHTMLRenderer]

    permission_classes = (IsAuthenticated,)

    def get(self, request):
        notify_id = request.GET["notify_id"]

        notify_del = Notification.objects.filter(
            id=notify_id, recipient=request.user
        )
        notify_del.delete()

        return HttpResponseRedirect(reverse("dashboard:dashboard"))


class DeleteAllNotify(APIView):
    renderer_classes = [TemplateHTMLRenderer]

    permission_classes = (IsAuthenticated,)

    def get(self, request):
        notify_del = Notification.objects.filter(recipient=request.user)
        notify_del.delete()

        return HttpResponseRedirect(reverse("dashboard:dashboard"))


class Index(APIView):
    renderer_classes = [TemplateHTMLRenderer]
    template_name = "webscanners/webscanner.html"

    permission_classes = (IsAuthenticated, permissions.IsAnalyst)

    def get(self, request):
        all_scans = WebScansDb.objects.filter(organization=request.user.organization)
        all_excluded_url = excluded_db.objects.filter(
            organization=request.user.organization
        )
        all_cookies = cookie_db.objects.filter(
            organization=request.user.organization
        )

        all_scans_db = ProjectDb.objects.filter(organization=request.user.organization)

        all_notify = request.user.notifications.unread()

        return render(
            request,
            "webscanners/webscanner.html",
            {
                "all_scans": all_scans,
                "all_excluded_url": all_excluded_url,
                "all_cookies": all_cookies,
                "all_scans_db": all_scans_db,
                "message": all_notify,
            },
        )



class WebTaskLaunch(APIView):
    permission_classes = (IsAuthenticated, permissions.IsAnalyst)

    def get(self, request):
        """List the current organization's active Celery Beat entries."""
        from django_celery_beat.models import PeriodicTask

        schedules = task_schedule_db.objects.filter(
            organization=request.user.organization
        ).values("task_id", "target", "scanner", "periodic_task")
        tasks = PeriodicTask.objects.filter(
            id__in=[row["task_id"] for row in schedules if str(row["task_id"]).isdigit()]
        ).values("id", "name", "enabled", "last_run_at", "next_run_at")
        return render(
            request,
            "webscanners/web_scan_schedule.html",
            {
                "all_scans_db": ProjectDb.objects.filter(
                    organization=request.user.organization
                ),
                "all_scheduled_scans": schedules,
                "beat_tasks": tasks,
            },
        )


class WebScanSchedule(APIView):
    renderer_classes = [TemplateHTMLRenderer]
    template_name = "webscanners/web_scan_schedule.html"

    permission_classes = (IsAuthenticated, permissions.IsAnalyst)

    def get(self, request):
        all_scans_db = ProjectDb.objects.filter(organization=request.user.organization)
        all_scheduled_scans = task_schedule_db.objects.filter(
            organization=request.user.organization
        )

        return render(
            request,
            "webscanners/web_scan_schedule.html",
            {"all_scans_db": all_scans_db, "all_scheduled_scans": all_scheduled_scans},
        )

    def post(self, request):
        from common.scheduling import create_periodic_task, parse_scan_time

        scan_url = request.POST.get("url") or ""
        scan_schedule_time = request.POST.get("datetime")
        project_uuid = request.POST.get("project_id")
        scanner = request.POST.get("scanner")
        periodic_task_value = request.POST.get("periodic_task_value")

        project = ProjectDb.objects.filter(
            uu_id=project_uuid, organization=request.user.organization
        ).first()
        schedule_time = parse_scan_time(scan_schedule_time)
        if project is None:
            messages.error(request, "Select a project from your organization")
            return HttpResponseRedirect(reverse("webscanners:web_scan_schedule"))
        if schedule_time is None:
            messages.error(request, "Invalid schedule date/time")
            return HttpResponseRedirect(reverse("webscanners:web_scan_schedule"))
        if scanner not in {"zap_scan", "burp_scan"}:
            messages.error(request, "Unsupported scanner")
            return HttpResponseRedirect(reverse("webscanners:web_scan_schedule"))

        targets = [target.strip() for target in scan_url.split(",") if target.strip()]
        for target in targets:
            schedule = task_schedule_db.objects.create(
                task_id="",
                target=target,
                schedule_time=scan_schedule_time,
                project=project,
                scanner=scanner,
                periodic_task=periodic_task_value,
                created_by=request.user,
                organization=request.user.organization,
            )
            periodic = create_periodic_task(
                name="archerysec-web-scan-%s" % schedule.id,
                task="common.tasks.run_web_scheduled_scan",
                args=[schedule.id],
                schedule_time=schedule_time,
                periodic_value=periodic_task_value,
            )
            schedule.task_id = str(periodic.id)
            schedule.save(update_fields=["task_id"])

        messages.success(request, "Scan schedule saved")
        return HttpResponseRedirect(reverse("webscanners:web_scan_schedule"))


class WebScanScheduleDelete(APIView):
    renderer_classes = [TemplateHTMLRenderer]
    template_name = "webscanners/web_scan_schedule.html"

    permission_classes = (IsAuthenticated, permissions.IsAnalyst)

    def post(self, request):
        from common.scheduling import delete_periodic_task

        task_id = request.POST.get("task_id")
        scan_item = str(task_id or "")
        taskid = scan_item.replace(" ", "")
        target_split = taskid.split(",")
        for raw_id in target_split:
            schedules = task_schedule_db.objects.filter(
                task_id=raw_id.strip(),
                organization=request.user.organization,
            )
            for schedule in schedules:
                delete_periodic_task(schedule.task_id)
            schedules.delete()

        return HttpResponseRedirect(reverse("webscanners:web_scan_schedule"))


class AddCookies(APIView):
    renderer_classes = [TemplateHTMLRenderer]
    template_name = "webscanners/web_scan_schedule.html"

    permission_classes = (IsAuthenticated, permissions.IsAnalyst)

    def get(self, request):
        return render(request, "webscanners/cookie_add.html")

    def post(self, request):
        target_url = request.POST.get("url")
        target_cookies = request.POST.get("cookies")
        all_cookie_url = cookie_db.objects.filter(
            Q(url__icontains=target_url),
            organization=request.user.organization,
        )
        for da in all_cookie_url:
            global cookies
            cookies = da.url

        if cookies == target_url:
            cookie_db.objects.filter(
                Q(url__icontains=target_url),
                organization=request.user.organization,
            ).update(
                cookie=target_cookies
            )
            return HttpResponseRedirect(reverse("webscanners:index"))
        else:
            data_dump = cookie_db(
                url=target_url,
                cookie=target_cookies,
                organization=request.user.organization,
            )
            data_dump.save()
            return HttpResponseRedirect(reverse("webscanners:index"))
