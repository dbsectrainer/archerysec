"""Scheduling tests for the Celery Beat migration."""

from django.test import Client, TestCase
from django_celery_beat.models import PeriodicTask

from networkscanners.models import TaskScheduleDb
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile
from webscanners.models import task_schedule_db

PASSWORD = "ScheduleTest!2345"


class SchedulingTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="schedule-org-b", description="", logo="", contact="", address=""
        )
        cls.user_a = UserProfile.objects.create_user(
            name="A", email="sched-a@example.com", password=PASSWORD, role=1,
            organization=cls.org_a.id,
        )
        cls.user_b = UserProfile.objects.create_user(
            name="B", email="sched-b@example.com", password=PASSWORD, role=1,
            organization=cls.org_b.id,
        )
        cls.project_a = ProjectDb.objects.create(
            project_name="schedule-project", project_disc="", organization=cls.org_a
        )
        cls.project_b = ProjectDb.objects.create(
            project_name="schedule-project-b", project_disc="", organization=cls.org_b
        )

    def setUp(self):
        self.client_a = Client()
        assert self.client_a.login(
            username="sched-a@example.com", password=PASSWORD
        )
        self.client_b = Client()
        assert self.client_b.login(
            username="sched-b@example.com", password=PASSWORD
        )

    def _create_web_schedule(self, periodic="DAILY", scanner="zap_scan"):
        return self.client_a.post(
            "/webscanners/web_scan_schedule/",
            {
                "url": "http://target.example",
                "datetime": "31/12/2030 10:30:00 AM",
                "project_id": str(self.project_a.uu_id),
                "scanner": scanner,
                "periodic_task_value": periodic,
            },
        )

    def test_web_schedule_creates_beat_entry(self):
        response = self._create_web_schedule()
        self.assertEqual(response.status_code, 302)
        schedule = task_schedule_db.objects.get(organization=self.org_a)
        self.assertEqual(schedule.target, "http://target.example")
        self.assertEqual(schedule.project_id, self.project_a.id)
        periodic = PeriodicTask.objects.get(id=schedule.task_id)
        self.assertEqual(periodic.task, "common.tasks.run_web_scheduled_scan")
        self.assertEqual(periodic.args, "[%s]" % schedule.id)
        self.assertTrue(periodic.enabled)

    def test_web_one_off_schedule_uses_clocked_schedule(self):
        response = self._create_web_schedule(periodic="None")
        self.assertEqual(response.status_code, 302)
        schedule = task_schedule_db.objects.get(organization=self.org_a)
        periodic = PeriodicTask.objects.get(id=schedule.task_id)
        self.assertTrue(periodic.one_off)
        self.assertIsNotNone(periodic.clocked)

    def test_web_schedule_delete_removes_beat_entry(self):
        self._create_web_schedule()
        schedule = task_schedule_db.objects.get(organization=self.org_a)
        response = self.client_a.post(
            "/webscanners/del_web_scan_schedule/", {"task_id": schedule.task_id}
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(
            task_schedule_db.objects.filter(pk=schedule.pk).exists()
        )
        self.assertFalse(PeriodicTask.objects.filter(id=schedule.task_id).exists())

    def test_other_organization_cannot_delete_web_schedule(self):
        self._create_web_schedule()
        schedule = task_schedule_db.objects.get(organization=self.org_a)
        response = self.client_b.post(
            "/webscanners/del_web_scan_schedule/", {"task_id": schedule.task_id}
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(task_schedule_db.objects.filter(pk=schedule.pk).exists())
        self.assertTrue(PeriodicTask.objects.filter(id=schedule.task_id).exists())

    def test_network_schedule_creates_beat_entry(self):
        response = self.client_a.post(
            "/networkscanners/net_scan_schedule/",
            {
                "ip": "10.0.0.10",
                "datetime": "31/12/2030 10:30:00 AM",
                "project_id": str(self.project_a.uu_id),
                "scanner": "open_vas",
                "periodic_task_value": "HOURLY",
            },
        )
        self.assertEqual(response.status_code, 302)
        schedule = TaskScheduleDb.objects.get(organization=self.org_a)
        self.assertEqual(schedule.project_id, str(self.project_a.uu_id))
        periodic = PeriodicTask.objects.get(id=schedule.task_id)
        self.assertEqual(periodic.task, "common.tasks.run_network_scheduled_scan")
        self.assertEqual(periodic.args, "[%s]" % schedule.id)

    def test_schedule_requires_project_from_same_organization(self):
        response = self.client_a.post(
            "/webscanners/web_scan_schedule/",
            {
                "url": "http://target.example",
                "datetime": "31/12/2030 10:30:00 AM",
                "project_id": str(self.project_b.uu_id),
                "scanner": "zap_scan",
                "periodic_task_value": "DAILY",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(task_schedule_db.objects.exists())
        self.assertFalse(PeriodicTask.objects.exists())

    def test_invalid_schedule_time_is_rejected(self):
        response = self.client_a.post(
            "/webscanners/web_scan_schedule/",
            {
                "url": "http://target.example",
                "datetime": "not-a-date",
                "project_id": str(self.project_a.uu_id),
                "scanner": "zap_scan",
                "periodic_task_value": "DAILY",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(task_schedule_db.objects.exists())
        self.assertFalse(PeriodicTask.objects.exists())

    def test_tasks_are_registered(self):
        import common.tasks  # noqa: F401
        from archerysecurity.celery import app

        app.loader.import_default_modules()
        self.assertIn(
            "common.tasks.run_web_scheduled_scan", app.tasks
        )
        self.assertIn(
            "common.tasks.run_network_scheduled_scan", app.tasks
        )
