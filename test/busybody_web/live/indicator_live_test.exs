defmodule BusybodyWeb.IndicatorLiveTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.BlocklistsFixtures
  import Busybody.SourcesFixtures
  import Ecto.Query, only: [from: 2]
  import Phoenix.LiveViewTest

  alias Busybody.Audit.Event
  alias Busybody.{Blocklists, Intel}
  alias Busybody.Intel.Observable
  alias Busybody.{Repo, Sources}

  defp ingest(source, attrs, days_ago \\ 0) do
    seen = DateTime.add(DateTime.utc_now(), -days_ago, :day)
    entry = Map.merge(%{type: :ipv4, value: "8.8.8.8", raw: %{}}, attrs)
    Intel.ingest(source, [entry], seen)
    Repo.get_by!(Observable, value: "8.8.8.8")
  end

  test "needs a signed-in user", %{conn: conn} do
    observable = ingest(source_fixture(), %{})

    assert {:error, {:redirect, %{to: "/users/log-in"}}} =
             live(conn, ~p"/indicators/#{observable}")
  end

  describe "signed in" do
    setup :register_and_log_in_user

    test "explains the score and shows what each source says", %{conn: conn} do
      ingest(source_fixture(%{name: "List", confidence: 50, tlp: :green}), %{})

      observable =
        ingest(source_fixture(%{name: "ThreatFox", confidence: 75}), %{
          description: "AsyncRAT botnet C2, port 6606"
        })

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")

      assert has_element?(view, "#verdict", "85")
      assert has_element?(view, "#verdict", "Malicious")
      assert has_element?(view, "#verdict li", "ThreatFox reports it with confidence 75")
      assert has_element?(view, "#verdict li", "1 more source reports it: +10")
      assert has_element?(view, "#source-reports tr:first-child", "AsyncRAT botnet C2, port 6606")
      assert has_element?(view, "#source-reports tr:last-child", "TLP:GREEN")

      assert has_element?(
               view,
               "#reports-chart[aria-label='Reports per day: 2 in the last 60 days']"
             )
    end

    test "shows every time to the minute in UTC, before any script runs", %{conn: conn} do
      ingest(source_fixture(%{name: "Old", confidence: 90}), %{}, 40)
      observable = ingest(source_fixture(%{name: "New", confidence: 10}), %{})
      utc = &Calendar.strftime(&1, "%-d %b %Y, %H:%M UTC")

      html = conn |> get(~p"/indicators/#{observable}") |> html_response(200)
      page = LazyHTML.from_document(html)
      text = &(page |> LazyHTML.query(&1) |> LazyHTML.text())

      assert text.("#first-seen") == utc.(observable.first_seen)
      assert text.("#last-seen") == utc.(observable.last_seen)
      assert text.("#expires") == utc.(observable.expires_at)

      for report <- Repo.preload(observable, :source_reports).source_reports do
        assert text.("#report-#{report.id}-first") == utc.(report.first_seen)
        assert text.("#report-#{report.id}-last") == utc.(report.last_seen)
      end
    end

    test "says whose report has aged, and what each bar of the chart stands for", %{conn: conn} do
      ingest(source_fixture(%{name: "Old", confidence: 90}), %{}, 10)
      observable = ingest(source_fixture(%{name: "New", confidence: 10}), %{})
      day = &(DateTime.utc_now() |> DateTime.add(&1, :day) |> Calendar.strftime("%-d %b %Y"))

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#verdict li", "Old last reported it 10 days ago")
      assert has_element?(view, "#reports-chart title", "#{day.(-10)}: 1 report")
      assert has_element?(view, "#reports-chart-ends span:first-child", day.(-59))
      assert has_element?(view, "#reports-chart-ends span:last-child", day.(0))
    end

    test "shows the value defanged, also in the title, and copies the plain one", %{conn: conn} do
      observable = ingest(source_fixture(), %{})
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")

      assert has_element?(view, "#indicator-value", "8[.]8[.]8[.]8")
      assert has_element?(view, ~s(button[data-copy="8.8.8.8"]), "Copy")
      assert page_title(view) =~ "8[.]8[.]8[.]8"
    end

    test "says that a source was withdrawn", %{conn: conn, scope: scope} do
      source = source_fixture(%{name: "Feed"})
      observable = ingest(source, %{})
      Busybody.Sources.withdraw(scope, source.id, "Bad", DateTime.utc_now())

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#source-reports td", "Source withdrawn, does not count since")
      assert has_element?(view, "#why", "No source reports this address now.")
    end

    test "cuts what a source says to 200 characters", %{conn: conn} do
      ingest(source_fixture(), %{description: String.duplicate("d", 201)})
      observable = ingest(source_fixture(), %{labels: [String.duplicate("l", 201)]})

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")

      for letter <- ["d", "l"] do
        assert has_element?(view, "#source-reports td", String.duplicate(letter, 200))
        refute has_element?(view, "#source-reports td", String.duplicate(letter, 201))
      end
    end

    test "notes a partial report", %{conn: conn} do
      observable = ingest(source_fixture(), %{partial: true})
      [report] = Repo.preload(observable, :source_reports).source_reports

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#report-#{report.id}-partial", "never blocked")
    end

    test "says since when a value is no longer on a list", %{conn: conn} do
      source = source_fixture()
      observable = ingest(source, %{}, 2)
      now = DateTime.utc_now()
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      refute has_element?(view, "#source-reports td", "No longer on this list")

      assert Intel.expire_left(source, DateTime.add(now, -1, :day), now) == 1
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#source-reports td", "No longer on this list since")
      assert has_element?(view, "#source-reports td", "Was on its list")
    end

    test "says when every report has expired", %{conn: conn} do
      observable = ingest(source_fixture(), %{}, 40)
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")

      assert has_element?(view, "#verdict", "Unknown")
      assert has_element?(view, "#verdict li", "Every report about it has expired")
      assert has_element?(view, "#why", "No source reports this address now.")
    end

    test "puts the indicator on a blocklist", %{conn: conn, scope: scope} do
      observable = ingest(source_fixture(%{confidence: 40}), %{})
      {blocklist, _token} = blocklist_fixture(scope, %{name: "Firewall"})
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#on-blocklists", "None")

      view |> element("#ask-block") |> render_click()

      assert has_element?(
               view,
               "#add-to-blocklist p",
               "always be on this list, whatever its score"
             )

      refute has_element?(view, "#block-on-new-list")

      view |> form("#add-to-blocklist", add: %{blocklist_id: blocklist.id}) |> render_submit()
      assert has_element?(view, "#on-blocklists a", "Firewall")
    end

    test "blocks it on a new list when there is none, and shows its address once", %{
      conn: conn,
      scope: scope
    } do
      observable = ingest(source_fixture(%{confidence: 40}), %{})
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      view |> element("#ask-block") |> render_click()
      assert has_element?(view, "#block-on-new-list p", "There is no blocklist yet")

      view |> form("#block-on-new-list", new: %{name: "!!"}) |> render_submit()
      assert has_element?(view, "#block-on-new-list", "Address made from the name")
      assert Blocklists.list(scope) == []

      view |> form("#block-on-new-list", new: %{name: "By hand"}) |> render_submit()
      assert has_element?(view, "#on-blocklists a", "By hand")
      assert has_element?(view, "#token-url", "/feeds/by-hand.txt?token=")
      assert [%{types: [], verdicts: []} = blocklist] = Blocklists.list(scope)
      assert Blocklists.count(blocklist, DateTime.utc_now()) == 1

      assert ["blocklist.create", "blocklist.include"] =
               Repo.all(
                 from e in Event, where: e.subject == "by-hand", order_by: e.id, select: e.action
               )
    end

    test "says why a network can't be blocked, instead of asking where", %{conn: conn} do
      drop = source_fixture(%{min_ipv4_prefix: 12})
      now = DateTime.utc_now()
      Intel.ingest(drop, [%{type: :ipv4_cidr, value: "45.16.0.0/12", raw: %{}}], now)
      network = Repo.get_by!(Observable, value: "45.16.0.0/12")

      {:ok, view, _html} = live(conn, ~p"/indicators/#{network}")
      view |> element("#ask-block") |> render_click()
      assert has_element?(view, "#flash-error", "too large to block")
      refute has_element?(view, "#block-question")
    end

    test "says in a sentence who reports it, and what each feed holds", %{conn: conn} do
      Sources.install_presets()
      observable = ingest(Repo.get_by!(Sources.Source, name: "IPsum"), %{})
      ipsum = "IPsum, which collects addresses found on at least three public blocklists."

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#why", "One source reports this address: #{ipsum}")

      own = %{name: "Ours", confidence: 95, config: %{"url" => "https://lists.example/a?key=k"}}
      ingest(source_fixture(own), %{})
      ingest(source_fixture(%{name: "Past"}), %{}, 40)

      {:ok, view, html} = live(conn, ~p"/indicators/#{observable}")
      ours = "2 sources report this address. The surest is Ours, which comes from lists.example."
      assert has_element?(view, "#why", ours)

      assert has_element?(
               view,
               "#source-reports td p",
               "Collects addresses found on at least three"
             )

      assert has_element?(view, "#source-reports td p", "Comes from lists.example.")
      refute html =~ "key=k"
    end

    test "lists what the team decided about it", %{conn: conn, scope: scope} do
      observable = ingest(source_fixture(%{confidence: 90}), %{})
      entry = [%{type: :ipv4, value: "8.8.8.8"}]
      blocklist_fixture(scope, %{name: "By filter"})

      for {name, kind} <- [{"Firewall", :include}, {"Proxy", :exclude}] do
        {blocklist, _token} = blocklist_fixture(scope, %{name: name})
        :ok = Blocklists.put_entries(scope, blocklist, kind, entry)
      end

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#on-blocklists > a", "By filter")
      refute has_element?(view, "#on-blocklists > a", "Firewall")
      assert has_element?(view, "#on-blocklists > span", ~r/Always on\s+Firewall\s*$/)
      assert has_element?(view, "#on-blocklists > span", ~r/Never on\s+Proxy/)

      :ok = Busybody.Allowlist.add(scope, entry, "Our office")
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#on-blocklists > span", ~r/Never blocked:\s+Our office/)

      assert has_element?(
               view,
               "#on-blocklists > span",
               ~r/Always on\s+Firewall\s+\(not served\)/
             )
    end

    test "marks a false positive, and undoes it", %{conn: conn, scope: scope, user: user} do
      observable = ingest(source_fixture(%{confidence: 90}), %{})
      blocklist_fixture(scope, %{name: "Firewall"})
      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#on-blocklists a", "Firewall")

      view |> element("#ask-false-positive") |> render_click()
      view |> element("#mark-false-positive") |> render_click()
      assert has_element?(view, "#false-positive", user.email)
      assert has_element?(view, "#verdict.bg-gray-100", "The sources still score it 90")
      assert has_element?(view, "#verdict li", "with confidence 90")
      assert has_element?(view, "#on-blocklists", "None")
      refute has_element?(view, "#ask-block")

      view |> element("#unmark-false-positive") |> render_click()
      refute has_element?(view, "#false-positive")
      assert has_element?(view, "#on-blocklists a", "Firewall")
    end

    test "says what a false positive takes off the blocklists, before it is marked", context do
      %{conn: conn, scope: scope} = context
      source = source_fixture(%{confidence: 90})
      observable = ingest(source, %{})
      ingest(source, %{type: :ipv4_cidr, value: "8.8.8.0/24"})
      ingest(source, %{type: :ipv4_cidr, value: "9.9.9.0/24"})
      ingest(source, %{type: :domain, value: "evil.com"})

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      view |> element("#ask-false-positive") |> render_click()
      assert has_element?(view, "#false-positive-question", "on no blocklist now")

      for name <- ["Firewall", "Proxy"], do: blocklist_fixture(scope, %{name: name})
      view |> element("#cancel-false-positive") |> render_click()
      refute has_element?(view, "#false-positive-question")

      view |> element("#ask-false-positive") |> render_click()

      assert has_element?(
               view,
               "#false-positive-question",
               "off 2 blocklists, and with it 1 network"
             )

      refute has_element?(view, "#false-positive")

      view |> element("#mark-false-positive") |> render_click()
      network = Repo.get_by!(Observable, value: "8.8.8.0/24")
      {:ok, view, _html} = live(conn, ~p"/indicators/#{network}")
      assert has_element?(view, "#verdict", "It contains a false positive")
      assert has_element?(view, "#on-blocklists", "None")
    end

    test "says that an indicator is gone, on the page with the search box", %{conn: conn} do
      for id <- [0, 2 ** 63, "abc"] do
        assert {:ok, view, _html} =
                 conn |> live(~p"/indicators/#{id}") |> follow_redirect(conn, ~p"/")

        assert has_element?(view, "#flash-error", "That indicator is gone.")
        assert has_element?(view, "#search_paste")
      end
    end

    test "shows the record of a source as text, with nothing in it to click", %{conn: conn} do
      raw = %{"url" => "http://evil.example/a", "note" => "<b>10.1.2.3</b>", "none" => nil}
      observable = ingest(source_fixture(%{name: "Feed"}), %{raw: raw})
      ingest(source_fixture(%{name: "Long"}), %{raw: %{"line" => String.duplicate("x", 100_001)}})
      reports = Repo.preload(observable, source_reports: :source).source_reports
      [feed, long] = Enum.sort_by(reports, & &1.source.name)

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      refute has_element?(view, "#record")
      view |> element("#show-record-#{feed.id}") |> render_click()
      assert has_element?(view, "#record h2", "What Feed sent")
      assert has_element?(view, "#record pre", ~s("url": "hxxp://evil[.]example/a"))
      assert has_element?(view, "#record pre", "<b>10[.]1[.]2[.]3</b>")
      assert has_element?(view, "#record pre", ~s("none": null))
      refute has_element?(view, "#record pre *")
      refute has_element?(view, "#record", "Only the first")

      view |> element("#show-record-#{long.id}") |> render_click()
      assert has_element?(view, "#record", "Only the first 100000 characters")

      view |> element("#hide-record") |> render_click()
      refute has_element?(view, "#record")
    end

    test "shows no record of another indicator", %{conn: conn} do
      source = source_fixture()
      observable = ingest(source, %{})
      Intel.ingest(source, [%{type: :domain, value: "evil.com", raw: %{}}], DateTime.utc_now())

      [other] =
        Repo.preload(Repo.get_by!(Observable, value: "evil.com"), :source_reports).source_reports

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      render_click(view, "show_record", %{"id" => to_string(other.id)})
      refute has_element?(view, "#record")
    end

    test "links the other hashes of the same file", %{conn: conn} do
      hashes = [md5: String.duplicate("a", 32), sha256: String.duplicate("b", 64)]

      entries =
        for {type, value} <- hashes, do: %{type: type, value: value, raw: %{}, sample: "s"}

      Intel.ingest(source_fixture(), entries, DateTime.utc_now())
      [md5, sha256] = for {_type, value} <- hashes, do: Repo.get_by!(Observable, value: value)

      {:ok, view, _html} = live(conn, ~p"/indicators/#{md5}")
      assert has_element?(view, "#same-file a[href='/indicators/#{sha256.id}']", sha256.value)
      refute has_element?(view, "#same-file a[href='/indicators/#{md5.id}']")

      {:ok, view, _html} = live(conn, ~p"/indicators/#{ingest(source_fixture(), %{})}")
      refute has_element?(view, "#same-file")
    end

    test "says when the allowlist covers it, and cannot block it", %{conn: conn, scope: scope} do
      observable = ingest(source_fixture(), %{})
      blocklist_fixture(scope)
      :ok = Busybody.Allowlist.add(scope, [%{type: :ipv4, value: "8.8.8.8"}], "Our office")

      {:ok, view, _html} = live(conn, ~p"/indicators/#{observable}")
      assert has_element?(view, "#allowed-by", "Our office")
      assert has_element?(view, "#allowed-by", "8[.]8[.]8[.]8")
      refute has_element?(view, "#ask-block")
    end
  end

  test "counts reports for each day, up to today" do
    source = source_fixture()
    for days_ago <- [0, 2, 2, 70], do: ingest(source, %{}, days_ago)
    observable = ingest(source_fixture(), %{}, 2)

    today = Date.utc_today()

    assert Intel.reports_per_day(observable, today, 4) ==
             Enum.zip(Date.range(Date.add(today, -3), today), [0, 2, 0, 1])
  end
end
