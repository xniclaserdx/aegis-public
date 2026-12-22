"""Exercise the offline monitor in Chromium. Run with python browser_checks.py."""

import os
import unittest

from playwright.sync_api import sync_playwright

from dashboard_demo import render_demo


class DashboardBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = cls.enterClassContext(sync_playwright())
        cls.browser = engine.chromium.launch(channel=os.getenv("BROWSER_CHANNEL"))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(offline=True)
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(4000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", lambda request: self.errors.append(request.url))
        self.page.set_content(render_demo())
        self.page.locator("#run").click()
        self.assertEqual(self.page.inner_text("#state"), "Stopped")

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def test_filter_reset_and_restart(self):
        page = self.page
        self.assertEqual(page.locator("#rows tr").count(), 5)
        page.click("#filter")
        self.assertGreater(page.locator("#rows .flagged").count(), 0)
        self.assertEqual(page.locator("#rows tr:not(:has(.flagged))").count(), 0)
        page.click("#reset")
        for field in ("#normal", "#flagged", "#total"):
            self.assertEqual(page.inner_text(field), "0")
        self.assertEqual(page.locator("#plot svg").count(), 0)
        page.click("#filter")
        page.click("#run")
        page.wait_for_selector("#plot svg")
        self.assertEqual(page.inner_text("#state"), "Running")
        self.assertGreater(int(page.inner_text("#total")), 0)

    def test_session_events_clear_stale_views(self):
        page = self.page
        page.evaluate("""() => {
            window.events = {};
            bindSimulation({on: (name, handler) => events[name] = handler});
            events.simulation_status({status: "starting"});
        }""")
        self.assertTrue(page.is_visible("#loading"))
        self.assertEqual(page.inner_text("#run"), "Stop")
        page.evaluate("events.disconnect('transport close')")
        self.assertEqual(page.inner_text("#total"), "0")
        self.assertTrue(page.is_disabled("#run"))
        page.evaluate("events.simulation_status({status: 'started', normal_count: 7, bad_count: 2})")
        self.assertEqual(page.inner_text("#normal"), "7")
        self.assertEqual(page.inner_text("#total"), "0")
        page.evaluate("events.simulation_status({status: 'expired'})")
        self.assertEqual(page.inner_text("#state"), "Signed out")
        self.assertTrue(page.is_disabled("#run"))
        self.assertEqual(page.inner_text("#normal"), "0")

    def test_responsive_layout_and_theme(self):
        page = self.page
        for width in (360, 728, 1280):
            with self.subTest(width=width):
                page.set_viewport_size({"width": width, "height": 900})
                self.assertLessEqual(page.locator("body").evaluate("body => body.scrollWidth"), width)
                self.assertEqual(page.locator("#plot polyline").count(), 2)
        before = page.locator("article").first.evaluate("el => getComputedStyle(el).backgroundColor")
        page.click("#theme")
        after = page.locator("article").first.evaluate("el => getComputedStyle(el).backgroundColor")
        self.assertNotEqual(before, after)


if __name__ == "__main__":
    unittest.main()
