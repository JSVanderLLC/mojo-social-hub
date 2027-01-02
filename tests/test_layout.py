"""The hub's pages: navigation, and the home, profiles, insights and settings pages."""
from tests.test_accounts import customer  # noqa: F401  (a fixture)
from tests.test_broadcast import publish, three_profiles


def test_signed_in_pages_share_the_navigation(signed_in):
    for path, name in (("/hub", "Home"), ("/hub/profiles", "Profiles"), ("/hub/insights", "Insights"),
                       ("/hub/settings", "More"), ("/compose", "Write a post")):
        html = signed_in.get(path).get_data(as_text=True)
        assert '<nav class="nav"' in html and 'aria-current="page"' in html, path
        current = html.split('aria-current="page"')[1].split("</a>")[0]
        assert name in current, path


def test_signed_out_pages_have_no_navigation(client):
    assert b'<nav class="nav"' not in client.get("/").data
    assert client.get("/hub/insights").status_code == 302


def test_profiles_page_lists_and_connects(app, http, signed_in):
    three_profiles(app, http)
    html = signed_in.get("/hub/profiles").get_data(as_text=True)
    assert "@jex" in html and "/connect/x" in html and "/disconnect/x/42" in html


def test_home_counts_and_insights_count_what_was_sent(app, http, signed_in):
    three_profiles(app, http)
    assert "Nothing to count yet" in signed_in.get("/hub/insights").get_data(as_text=True)
    publish(signed_in, ["x:42", "facebook:77"])
    home = signed_in.get("/hub").get_data(as_text=True)
    assert "<b>3</b><span>Profiles connected" in home and "Sent to 2" in home
    html = signed_in.get("/hub/insights").get_data(as_text=True)
    assert "<b>2</b><span>Delivered by the hub" in html and html.count("1 sent") == 2


def test_insights_only_count_the_signed_in_account(app, http, signed_in, customer):
    three_profiles(app, http)
    publish(signed_in, ["x:42"])
    assert "<b>0</b><span>Delivered by the hub" in customer.get("/hub/insights").get_data(as_text=True)
