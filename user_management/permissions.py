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

from rest_framework import permissions

from archeryapi.models import OrgAPIKey


class IsSuperAdmin(permissions.BasePermission):
    """Allow only platform superusers (organization administration)."""

    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.is_superuser
        )


class IsAdmin(permissions.BasePermission):
    """Allow for Admin only"""

    allowed_roles = ["Admin"]

    def has_permission(self, request, view):
        """Check if user with admin access"""
        return str(request.user.role) in self.allowed_roles


class IsAnalyst(permissions.BasePermission):
    """Allow for Analyst and Admin only"""

    allowed_roles = ["Admin", "Analyst"]

    def has_permission(self, request, view):
        """Check if user with Analyst access"""
        return str(request.user.role) in self.allowed_roles


class IsViewer(permissions.BasePermission):
    """Allow for Viewer, Editor and Admin only"""

    allowed_roles = ["Admin", "Analyst", "Viewer"]

    def has_permission(self, request, view):
        """Check if user with Viewer access"""
        return str(request.user.role) in self.allowed_roles


class IsSelfOrAdmin(permissions.BasePermission):
    """Allow for Self or Admin only"""

    allowed_roles = ["Admin"]

    def has_object_permission(self, request, view, obj):
        """Check if user is trying to use it's own data"""
        return (
            obj.user.id == request.user.id
            or str(request.user.role) in self.allowed_roles
        )


class IsOwnerOrAdminOnly(permissions.BasePermission):
    """
    Custom permission to only allow owners of an object or admin to edit it.
    """

    allowed_roles = ["Admin"]

    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True

        elif str(request.user.role) in self.allowed_roles:
            return True
        else:
            # Write permissions are only allowed to the owner of the snippet.
            return obj.owner == request.user


class VerifyAPIKey(permissions.BasePermission):
    """Authenticate a request with an organization-scoped API key.

    The key owner becomes ``request.user`` for the rest of the request. An
    already-authenticated session user may only use a key that belongs to
    their own organization; this prevents a user from borrowing another
    tenant's key.
    """

    def has_permission(self, request, view):
        api_key = request.META.get("HTTP_X_API_KEY")
        if not api_key:
            return False
        key_object = OrgAPIKey.objects.filter(
            api_key=api_key, is_active=True
        ).select_related("created_by", "organization").first()
        if key_object is None or key_object.organization_id is None:
            return False

        owner = key_object.created_by
        if owner is None or not owner.is_active:
            return False

        if request.user and request.user.is_authenticated:
            if request.user.organization_id != key_object.organization_id:
                return False
            return True

        # API-key-only request: act as the (active) key owner.
        if owner.organization_id != key_object.organization_id:
            return False
        request.user = owner
        request.auth = key_object
        return True
