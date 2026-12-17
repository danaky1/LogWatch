"""Isolated browser smoke checks. Requires separately installed Playwright/Chromium."""
import json
import argparse
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import Error, expect, sync_playwright

from logwatch.sandbox import make_test_server as make_server
from logwatch.classification import ModelClassifier


def main(model_path=None):
    with tempfile.TemporaryDirectory() as temp:
        server = make_server(port=0, classifier=ModelClassifier(model_path) if model_path else None)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            records = [{"event_id": str(i), "service": "browser-test", "source_ip": "192.0.2.1",
                        "message": "Authentication failed"} for i in range(7)]
            records += [{"event_id": "xss", "service": "browser-test", "message": '<img src=x onerror="window.injected=true"> ОШИБКА'}]
            server.store.ingest(records)
            errors = []
            screenshots = Path("data/qa")
            screenshots.mkdir(parents=True, exist_ok=True)
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 1000})
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.wait_for_function("document.querySelectorAll('#events tr').length === 8")
                assert page.locator("#classifier-name").inner_text() == server.store.classifier.name
                assert page.locator("#incidents tr").count() == 1
                page.get_by_role("button", name="Открыть", exact=True).click()
                page.locator("#detail").wait_for(state="visible")
                page.wait_for_function("document.querySelector('#evidence').textContent.includes('Authentication failed')")
                assert page.locator("#evidence article").count() == 7
                page.locator("#evidence button").first.click()
                expect(page.locator("#raw-log")).to_contain_text("Authentication failed")
                page.locator("#raw-dialog button").click()
                page.locator('#review-status').select_option('confirmed')
                page.locator('#review-comment').fill('Проверены исходные записи')
                page.locator('#review-save').click()
                expect(page.locator('#incident-status')).to_have_text('Подтверждён')
                page.locator('#review-history').get_by_text('Проверены исходные записи').wait_for()
                page.locator('#review-status').select_option('false_positive')
                page.locator('#review-comment').fill('Учебная проверка')
                page.locator('#review-save').click()
                expect(page.locator('#incident-status')).to_have_text('Ложное срабатывание')
                page.get_by_role("button", name="Закрыть карточку").click()
                page.locator("#detail").wait_for(state="hidden")
                page.get_by_role('button', name='Открыть', exact=True).click()
                page.locator('#review-history').get_by_text('Учебная проверка').wait_for()
                page.screenshot(path=str(screenshots / 'incident-review.png'), full_page=True)
                page.locator('#hide').click()
                page.locator("#query").fill("ошибка")
                page.locator("#filter").click()
                page.wait_for_function("document.querySelectorAll('#events tr').length === 1 && document.querySelector('#events').textContent.includes('ОШИБКА')")
                assert page.locator("#events img").count() == 0
                assert page.evaluate("window.injected === undefined")
                page.locator("#service").fill("no-such-service")
                page.locator("#filter").click()
                page.get_by_text("Событий пока нет или фильтр не дал результатов.", exact=True).wait_for()
                page.locator("#service").fill("")
                page.locator("#query").fill("")
                page.locator("#category").select_option("authentication_failure")
                page.locator("#filter").click()
                page.wait_for_function("document.querySelectorAll('#events tr').length === 7")
                page.screenshot(path=str(screenshots / "desktop.png"), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "Mobile page overflows horizontally"
                assert page.locator("#incidents").evaluate("e => e.closest('.scroll').scrollWidth > e.closest('.scroll').clientWidth"), "Mobile tables must scroll instead of crushing columns"
                page.screenshot(path=str(screenshots / "mobile.png"), full_page=True)
                # Exercise the visible error state and successful recovery.
                page.route("**/api/events?*", lambda route: route.fulfill(status=503, body="unavailable"))
                page.locator("#refresh").click()
                page.wait_for_function("document.querySelector('#error').textContent.length > 0")
                page.unroute("**/api/events?*")
                page.locator("#refresh").click()
                page.wait_for_function("document.querySelector('#error').textContent === ''")
                server.store.ingest([{"event_id": f"page-{n}", "service": "paging", "message": f"Page log {n}"} for n in range(32)])
                page.locator("#category").select_option("")
                page.locator("#service").fill("paging")
                page.locator("#filter").click()
                expect(page.locator("#events tr")).to_have_count(25)
                page.locator("#events-next").click()
                expect(page.locator("#events tr")).to_have_count(7)
                expect(page.locator("#events-page")).to_have_text("Страница 2")
                page.locator("#events-prev").click()
                expect(page.locator("#events tr")).to_have_count(25)
                with page.expect_download() as download:
                    page.locator("#export-reviews").click()
                exported = json.loads(download.value.path().read_bytes())
                assert [r["status"] for r in exported] == ["false_positive", "confirmed"], exported

                # Product workflow: restore filters/deep links and repair a rejected source record.
                page.reload()
                expect(page.locator('#service')).to_have_value('paging')
                expect(page.locator('#events tr')).to_have_count(25)
                page.get_by_role('button', name='Открыть', exact=True).click()
                page.locator('#detail').wait_for(state='visible')
                assert '#incident=' in page.url
                page.reload()
                page.locator('#detail').wait_for(state='visible')
                page.locator('#assignee').fill('Дежурный')
                page.locator('#assign-form button').click()
                expect(page.locator('#incident-assignee')).to_have_text('Дежурный')
                original_time = server.store.events(service='browser-test', category='authentication_failure')[0]['timestamp']
                server.store.ingest([{"event_id": "live-card-update", "timestamp": original_time, "service": "browser-test", "source_ip": "192.0.2.1", "message": "Authentication failed"}])
                expect(page.locator('#evidence article')).to_have_count(8, timeout=10000)
                page.locator('#review-comment').fill('Несохранённый комментарий')
                page.evaluate('refreshDetail()')
                expect(page.locator('#review-comment')).to_have_value('Несохранённый комментарий')
                page.locator('#hide').click()
                server.store.ingest([{'event_id': 'repair', 'service': 'broken-source', 'message': ''}], partial=True)
                page.locator('#refresh').click()
                expect(page.locator('#system-status')).to_contain_text('В карантине: 1')
                page.locator('#quarantine-items button').click()
                page.locator('#retry-json').fill(json.dumps({'event_id': 'repair', 'service': 'broken-source', 'message': 'Repaired record'}))
                page.locator('#retry-form button').click()
                expect(page.locator('#system-status')).to_contain_text('В карантине: 0')

                delayed = []
                def reorder(route):
                    if "query=older" in route.request.url:
                        delayed.append(route)
                    else:
                        route.fulfill(json={"items": [{"ts": 0, "service": "paging", "category": "unknown",
                                                       "message": "latest result"}], "next_cursor": None})

                page.route("**/api/events?*", reorder)
                page.locator("#query").fill("older")
                with page.expect_request("**/api/events?query=older*"):
                    page.locator("#filter").click()
                page.locator("#query").fill("latest")
                page.locator("#filter").click()
                expect(page.locator("#events")).to_contain_text("latest result")
                assert len(delayed) == 1
                try:
                    delayed[0].fulfill(json={"items": [{"ts": 0, "message": "obsolete result"}], "next_cursor": None})
                except Error:
                    pass  # The earlier browser request can already be canceled.
                expect(page.locator("#events")).to_contain_text("latest result")
                assert not errors, errors
                browser.close()
            print(json.dumps({"browser": "PASS", "checks": ["cards", "evidence", "raw-dialog", "search", "filters",
                  "pagination", "export", "out-of-order responses", "empty-state", "xss", "mobile-width", "error-recovery",
                  "url-filters", "deep-link", "assignment", "live-card-update", "preserve-draft", "system-status", "quarantine-repair", "no-js-errors"]}))
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
            server.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Optional JSON model for hybrid mode")
    main(parser.parse_args().model)
