import sys, time, subprocess, pathlib, json
from playwright.sync_api import sync_playwright

out = pathlib.Path("docs/v3" if "--capture" in sys.argv else ".venv/screens")
out.mkdir(parents=True, exist_ok=True)
server = subprocess.Popen(
    [
        sys.executable,
        "-m",
        "uvicorn",
        "threatlens.api:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8765",
        "--log-level",
        "error",
    ]
)
try:
    time.sleep(3)
    assert server.poll() is None
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        p = browser.new_page(viewport={"width": 1440, "height": 900})
        errors = []
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.on("console", lambda m: print(m.text[:200]) if m.type == "error" else None)
        p.set_default_timeout(6000)
        p.goto("http://127.0.0.1:8765")

        def click(t):
            p.get_by_text(t, exact=True).first.click()
            p.wait_for_timeout(300)

        def nav(t):
            p.locator("nav").get_by_role("button", name=t, exact=True).click()
            p.wait_for_timeout(450)

        def shot(name):
            for w, h in [(1920, 1080), (1440, 900)]:
                p.set_viewport_size(dict(width=w, height=h))
                p.wait_for_timeout(450)
                p.mouse.move(1, 1)
                assert p.locator("main").count()
                assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"), (
                    name
                )
                p.screenshot(path=out / f"{name}-{w}.png")
            print(name, flush=True)

        p.get_by_text("Load demo scenario").wait_for()

        shot("empty")
        def slow_scenario(route):
            time.sleep(0.55)
            route.continue_()
        p.route("**/api/scenario", slow_scenario)
        p.get_by_text("Load demo scenario").click()
        p.get_by_role("status").wait_for()
        p.get_by_text("Recent cases").wait_for()

        shot("overview")
        click("Credential lure on LAB-08")
        assert p.get_by_label("Case title").input_value()=="Credential lure on LAB-08"
        nav("Settings")
        shot("settings")

        nav("IOC Investigation")
        shot("investigation")
        click("Evidence")
        shot("evidence")
        click("Timeline")
        assert p.locator(".event").count() > 0
        click("Recommendations")
        nav("IOC Relationships")
        p.wait_for_selector(".cy canvas")
        shot("graph")
        box=p.locator(".cy").bounding_box()
        p.mouse.move(box["x"]+25,box["y"]+25)
        p.mouse.down()
        p.mouse.move(box["x"]+60,box["y"]+50,steps=6)
        p.mouse.up()
        p.get_by_title("Fit graph",exact=True).click()
        click("URL host")
        click("DNS A")
        assert p.locator(".graphlayout .stack code").first.inner_text() == "192.0.2.42"
        for t in ["Zoom in", "Zoom out", "Fit graph"]:
            p.get_by_title(t, exact=True).click()
        p.get_by_label("Source filter").select_option(label="VirusTotal")
        nav("Threat Hunting")
        click("Sentinel KQL")
        shot("hunting")
        click("Sigma")
        with p.expect_download() as d:
            click("Download")
        assert d.value.suggested_filename.endswith("yml")
        nav("Bulk Analysis")
        shot("bulk")
        p.get_by_title("Next page").click()
        p.get_by_title("Previous page").click()
        click("Score")
        p.get_by_label("Severity filter").select_option(label="Critical")
        p.get_by_label("Select page").check()
        with p.expect_download() as d:
            click("CSV (4)")
        assert "Simulated" in d.value.path().read_text()
        p.get_by_label("Indicator CSV").set_input_files("samples/invalid.csv")
        p.get_by_role("alert").wait_for()
        p.get_by_label("Dismiss").click()
        p.get_by_label("Indicator CSV").set_input_files("samples/scenario.csv")
        click("Analyze batch")
        p.get_by_text("Batch results").wait_for()
        nav("Internal Exposure")
        p.get_by_label("Security events").set_input_files("samples/security.json")
        click("Match locally")
        p.get_by_text("Evidence hits").wait_for()
        shot("exposure")
        p.get_by_label("Host filter").select_option(label="LAB-08")
        assert p.locator("tbody tr").count() == 2
        with p.expect_download() as d:
            click("All findings JSON")
        assert json.loads(d.value.path().read_text())[0]["matched"] == 3
        nav("Investigation Cases")
        click("Credential lure on LAB-08")
        shot("cases")
        p.get_by_label("Status filter").select_option(label="Open")
        assert p.locator(".queue").count() == 1
        nav("IOC Investigation")
        click("Add to case")
        p.get_by_label("Case title").fill("Training event")
        p.get_by_label("Analyst notes").fill("Verify synthetic evidence")
        click("Save case")
        p.get_by_text("Case saved in this session.").wait_for()
        click("Case report")
        p.locator(".preview canvas").wait_for()
        with p.expect_download() as d:
            click("Download PDF")
        assert d.value.path().read_bytes().startswith(b"%PDF")
        with p.expect_download() as d:
            click("Download JSON")
        assert (
            json.loads(d.value.path().read_text())["case"]["title"] == "Training event"
        )
        p.get_by_label("Investigation or case").select_option(index=3)
        p.locator(".preview canvas").wait_for()
        p.wait_for_timeout(900)
        shot("reports")
        nav("IOC Investigation")
        click("Generate report")
        p.locator(".preview canvas").wait_for()
        p.get_by_label("Global IOC search").fill("8.8.8.8")
        p.keyboard.press("Enter")
        p.get_by_text("Unknown", exact=True).first.wait_for()
        assert p.locator(".record .badge").inner_text() == "Unknown"
        print("Case, PDF and public DNS checks passed")
        p.get_by_label("Toggle sidebar").click()
        assert p.locator("aside").bounding_box()["width"] < 100
        p.get_by_label("Toggle sidebar").click()
        for w in [1024, 390]:
            p.set_viewport_size({"width": w, "height": 844})
            for name in [
                "Overview",
                "IOC Investigation",
                "Bulk Analysis",
                "IOC Relationships",
                "Threat Hunting",
                "Internal Exposure",
                "Investigation Cases",
                "Reports",
                "Settings",
            ]:
                nav(name)
                assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"), (
                    name,
                    w,
                )
        p.set_viewport_size({"width": 1440, "height": 900})
        p.get_by_label("Global IOC search").fill("bad host")
        p.keyboard.press("Enter")
        p.get_by_role("alert").wait_for()
        print(p.get_by_role("alert").inner_text())
        assert not errors, errors
        print("All browser checks passed.")
        browser.close()
finally:
    server.terminate()
    server.wait()
