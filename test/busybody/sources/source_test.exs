defmodule Busybody.Sources.SourceTest do
  use Busybody.DataCase, async: true

  import Busybody.AccountsFixtures
  import Busybody.SourcesFixtures

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.Sources
  alias Busybody.Sources.Source

  @url "https://taxii.example/api1/"

  defp taxii(attrs \\ %{}) do
    source_fixture(
      Map.merge(
        %{
          connector: "taxii",
          config: %{"url" => @url, "collection_id" => "c1", "auth" => "bearer"},
          secrets: %{"secret" => "old"}
        },
        attrs
      )
    )
  end

  defp form(source, params) do
    Map.merge(
      %{"name" => source.name, "interval_minutes" => "60", "confidence" => "80"},
      Map.merge(source.config, params)
    )
  end

  defp secrets(changeset), do: Ecto.Changeset.get_field(changeset, :secrets)

  describe "the page's changeset" do
    test "never shows secrets, and an empty one keeps the stored value" do
      source = taxii()

      assert secrets(Source.changeset(source, form(source, %{"secret" => ""}))) == %{
               "secret" => "old"
             }

      assert secrets(Source.changeset(source, form(source, %{"secret" => "new"}))) == %{
               "secret" => "new"
             }
    end

    test "a URL on another host or port drops the stored secrets" do
      source = taxii()
      other = form(source, %{"url" => "https://elsewhere.example/api1/"})
      assert secrets(Source.changeset(source, other)) == nil

      assert secrets(Source.changeset(source, Map.put(other, "secret", "new"))) ==
               %{"secret" => "new"}

      other_port = form(source, %{"url" => "https://taxii.example:8443/api1/"})
      assert secrets(Source.changeset(source, other_port)) == nil

      # The same host, another path or another case, is the same server.
      same = form(source, %{"url" => "https://TAXII.example/api2/"})
      assert secrets(Source.changeset(source, same)) == %{"secret" => "old"}
    end

    test "a setting with options takes only those values" do
      source = taxii()
      refute Source.changeset(source, form(source, %{"auth" => "magic"})).valid?
      assert Source.changeset(source, form(source, %{"auth" => "basic"})).valid?

      list =
        source_fixture(%{config: %{"url" => "https://lists.example/a.txt", "type" => "ipv4"}})

      refute Source.changeset(list, form(list, %{"type" => "ipv5"})).valid?
      assert Source.changeset(list, form(list, %{"type" => "domain"})).valid?
    end

    test "a plain http URL needs the opt-in, which TAXII does not have" do
      list =
        source_fixture(%{
          config: %{"url" => "https://lists.example/a.txt", "type" => "ipv4"},
          cursor: %{"position" => 1}
        })

      http = form(list, %{"url" => "HTTP://lists.example/a.txt", "allow_http" => "false"})

      assert {"Address of the list: plain http is not allowed for this source", _} =
               Source.changeset(list, http).errors[:config]

      changeset = Source.changeset(list, %{http | "allow_http" => "true"})
      assert changeset.valid?
      assert Ecto.Changeset.get_field(changeset, :config)["allow_http"] == true

      refute Source.changeset(list, form(list, %{"allow_http" => "maybe"})).valid?

      taxii = taxii(%{secrets: nil})
      http = form(taxii, %{"url" => "http://taxii.example/api1/", "allow_http" => "true"})

      assert {"API root or discovery URL: plain http is not allowed for this source", _} =
               Source.changeset(taxii, http).errors[:config]
    end

    test "changing only the http opt-in keeps the cursor, and off is the same as absent" do
      list =
        source_fixture(%{
          config: %{"url" => "https://lists.example/a.txt", "type" => "ipv4"},
          cursor: %{"position" => 1}
        })

      assert Source.changeset(list, form(list, %{"allow_http" => "false"})).changes[:config] ==
               nil

      on = list |> Source.changeset(form(list, %{"allow_http" => "true"})) |> Repo.update!()
      assert %Source{cursor: %{"position" => 1}, config: %{"allow_http" => true}} = on

      off = on |> Source.changeset(form(on, %{"allow_http" => "false"})) |> Repo.update!()
      assert off.config == list.config
      assert off.cursor == %{"position" => 1}
    end

    test "the http opt-in is refused, not cleared, for a source with a secret" do
      for secrets <- [%{"key" => "k"}, %{}] do
        list =
          source_fixture(%{
            config: %{"url" => "https://lists.example/a.txt", "type" => "ipv4"},
            secrets: secrets
          })

        changeset = Source.changeset(list, form(list, %{"allow_http" => "true"}))

        assert {"A source with a secret can't allow plain http", _} = changeset.errors[:config]
        assert Ecto.Changeset.get_field(changeset, :config)["allow_http"] == true
      end
    end

    test "refuses a URL that is not http or https" do
      for source <- [taxii(), source_fixture(%{config: %{"type" => "ipv4"}})],
          url <- [
            "lists.example/a.txt",
            "ftp://lists.example/a.txt",
            "file:///etc/passwd",
            "https:evil.com",
            "https://",
            "https:///a.txt",
            "//a.b"
          ] do
        changeset = Source.changeset(source, form(source, %{"url" => url}))
        assert {message, _} = changeset.errors[:config]
        assert message =~ "must start with https://"
      end

      source = taxii()
      assert Source.changeset(source, form(source, %{"url" => "HTTPS://a.example/"})).valid?
    end

    test "needs a URL, a name, an interval and a confidence from 0 to 100" do
      source = taxii()
      changeset = Source.changeset(source, form(source, %{"url" => ""}))
      assert {"API root or discovery URL: required", _} = changeset.errors[:config]

      changeset =
        Source.changeset(
          source,
          form(source, %{"name" => "", "interval_minutes" => "0", "confidence" => "101"})
        )

      assert %{name: [_], interval_minutes: [_], confidence: [_]} = errors_on(changeset)
    end
  end

  describe "saving" do
    setup do
      %{scope: Scope.for_user(user_fixture())}
    end

    test "a form opened before another change clears the cursor it would write back", %{
      scope: scope
    } do
      source = taxii(%{cursor: %{"added_after" => "x"}})
      old_form = form(source, %{})

      {:ok, _moved} =
        Sources.update(scope, source.id, form(source, %{"url" => "https://b.example/api1/"}))

      Repo.update_all(Source, set: [cursor: %{"added_after" => "y"}])

      assert {:ok, %Source{config: %{"url" => @url}, cursor: nil}} =
               Sources.update(scope, source.id, old_form)
    end

    test "is in the audit log, without secret values", %{scope: scope} do
      source = taxii()

      {:ok, _source} = Sources.update(scope, source.id, form(source, %{"secret" => "s3cret"}))

      {:ok, added} =
        Sources.create(scope, "generic_list", %{
          "name" => "Mine",
          "interval_minutes" => "60",
          "confidence" => "50",
          "url" => "https://lists.example/a.txt",
          "type" => "ipv4"
        })

      assert %Source{enabled: false, connector: "generic_list"} = added

      assert [
               %Event{action: "source.update", details: %{"fields" => ["secrets"]}},
               %Event{
                 action: "source.create",
                 subject: "Mine",
                 details: %{"kind" => "generic_list"}
               }
             ] = Repo.all(from e in Event, order_by: e.id)

      refute inspect(Repo.all(Event)) =~ "s3cret"
    end

    test "a name that another source has is an error", %{scope: scope} do
      taken = taxii()
      other = taxii(%{name: "Other"})

      assert {:error, changeset} =
               Sources.update(scope, other.id, form(other, %{"name" => taken.name}))

      assert %{name: ["has already been taken"]} = errors_on(changeset)
    end

    test "abuse.ch sources are not added", %{scope: scope} do
      assert_raise FunctionClauseError, fn -> Sources.create(scope, "threatfox", %{}) end
    end
  end
end
