"""
config/apps.py — Override de l'AdminConfig Django pour pointer sur notre
AdminSite custom (VoteSafeAdminSite).
"""
from __future__ import annotations

from django.contrib.admin.apps import AdminConfig


class VoteSafeAdminConfig(AdminConfig):
    """Active VoteSafeAdminSite comme site d'admin par defaut."""

    default_site = "config.admin_site.VoteSafeAdminSite"
