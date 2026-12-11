defmodule SimpleJournalSystemWeb.Api.AuthControllerTest.JournalHelper do
  alias SimpleJournalSystem.Accounts
  alias SimpleJournalSystem.Accounts.Roles
  alias SimpleJournalSystem.Journals

  def create_journal! do
    {:ok, journal} =
      Journals.create_journal(%{
        path: "api-journal-#{System.unique_integer([:positive])}",
        primary_locale: "en",
        enabled: 1,
        seq: 99
      })

    journal
  end

  def create_reader_group!(journal_id) do
    {:ok, group} =
      Accounts.create_user_group(%{
        context_id: journal_id,
        role_id: Roles.reader(),
        is_default: 1,
        permit_self_registration: 1
      })

    group
  end
end

defmodule SimpleJournalSystemWeb.Api.AuthControllerTest do
  use SimpleJournalSystemWeb.ConnCase

  import SimpleJournalSystem.AccountsFixtures

  alias SimpleJournalSystem.Accounts
  alias SimpleJournalSystem.Accounts.Roles
  alias SimpleJournalSystemWeb.Api.AuthControllerTest.JournalHelper

  setup do
    journal =
      JournalHelper.create_journal!()

    group =
      JournalHelper.create_reader_group!(journal.journal_id)

    %{journal: journal, group: group}
  end

  describe "POST /api/v1/register" do
    test "registers user, binds device, and returns a token", %{conn: conn, journal: journal} do
      params = register_params(journal)

      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/register", params)

      body = json_response(conn, 201)
      token = body["token"]

      assert body["token_type"] == "Bearer"
      assert body["user"]["email"] == params["email"]
      assert body["user"]["given_name"] == params["given_name"]
      refute String.contains?(token, "=")

      user = Accounts.get_user_by_email(params["email"])
      assert user

      binding = Accounts.get_device_binding_by_device_id(params["device_id"])
      assert binding.user_id == user.user_id

      assert [%{role_id: role_id}] =
               Accounts.list_user_roles_in_journal(user.user_id, journal.journal_id)

      assert role_id == Roles.reader()
    end

    test "rejects duplicate email without creating another account", %{
      conn: conn,
      journal: journal
    } do
      existing = user_fixture()
      params = Map.put(register_params(journal), "email", existing.email)

      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/register", params)

      body = json_response(conn, 422)
      assert body["email"]

      assert Accounts.get_user_by_email(params["email"]).user_id == existing.user_id
    end

    test "rejects a device already bound to another account", %{conn: conn, journal: journal} do
      first_params = register_params(journal)

      conn
      |> put_req_header("accept", "application/json")
      |> post(~p"/api/v1/register", first_params)
      |> json_response(201)

      second_params =
        journal
        |> register_params()
        |> Map.put("device_id", first_params["device_id"])

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/register", second_params)

      body = json_response(conn, 403)
      assert body["error"] =~ "Device ID"
      refute Accounts.get_user_by_email(second_params["email"])
    end

    test "rejects registration when journal has no self-registration reader group", %{
      conn: conn,
      journal: journal,
      group: group
    } do
      group
      |> Ecto.Changeset.change(permit_self_registration: 0)
      |> SimpleJournalSystem.Repo.update!()

      params = register_params(journal)

      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/register", params)

      body = json_response(conn, 422)
      assert body["error"] =~ "Registrasi mandiri"
      refute Accounts.get_user_by_email(params["email"])
    end

    test "rejects unknown journal", %{conn: conn} do
      params =
        register_params(%{path: "missing-journal", primary_locale: "en"})

      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/register", params)

      body = json_response(conn, 404)
      assert body["error"] =~ "Jurnal"
    end
  end

  describe "POST /api/v1/login" do
    test "logs in with email and returns a token", %{conn: conn, journal: journal} do
      params = register_params(journal)
      register_user(conn, params)

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/login", %{
          "login" => params["email"],
          "password" => params["password"],
          "device_id" => params["device_id"]
        })

      body = json_response(conn, 200)
      assert body["token"]
      assert body["user"]["email"] == params["email"]
    end

    test "logs in with username", %{conn: conn, journal: journal} do
      params = register_params(journal)
      register_user(conn, params)

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/login", %{
          "login" => params["username"],
          "password" => params["password"]
        })

      body = json_response(conn, 200)
      assert body["user"]["username"] == params["username"]
    end

    test "rejects invalid password", %{conn: conn, journal: journal} do
      params = register_params(journal)
      register_user(conn, params)

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/login", %{
          "login" => params["email"],
          "password" => "wrong-password"
        })

      assert %{"error" => _} = json_response(conn, 401)
    end

    test "rejects disabled account", %{conn: conn} do
      user = user_fixture()

      user
      |> Ecto.Changeset.change(disabled: 1)
      |> SimpleJournalSystem.Repo.update!()

      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/login", %{
          "login" => user.email,
          "password" => valid_user_password()
        })

      assert %{"error" => _} = json_response(conn, 401)
    end

    test "rejects a device bound to another account", %{journal: journal} do
      first_params = register_params(journal)
      register_user(build_conn(), first_params)

      second_params = register_params(journal)
      register_user(build_conn(), second_params)

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> post(~p"/api/v1/login", %{
          "login" => second_params["email"],
          "password" => second_params["password"],
          "device_id" => first_params["device_id"]
        })

      body = json_response(conn, 403)
      assert body["error"] =~ "Device ID"
    end
  end

  describe "GET /api/v1/me and DELETE /api/v1/logout" do
    test "returns current user and revokes token on logout", %{conn: conn, journal: journal} do
      params = register_params(journal)
      token = register_user(conn, params)

      conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> put_req_header("authorization", "Bearer #{token}")
        |> get(~p"/api/v1/me")

      body = json_response(conn, 200)
      assert body["user"]["email"] == params["email"]
      refute Map.has_key?(body["user"], "hashed_password")

      logout_conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> put_req_header("authorization", "Bearer #{token}")
        |> delete(~p"/api/v1/logout")

      assert %{"message" => _} = json_response(logout_conn, 200)

      expired_conn =
        build_conn()
        |> put_req_header("accept", "application/json")
        |> put_req_header("authorization", "Bearer #{token}")
        |> get(~p"/api/v1/me")

      assert %{"error" => "unauthorized"} = json_response(expired_conn, 401)
    end

    test "requires a bearer token and does not accept browser sessions", %{conn: conn} do
      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> get(~p"/api/v1/me")

      assert json_response(conn, 401)["error"] == "unauthorized"

      conn =
        build_conn()
        |> log_in_user(user_fixture())
        |> put_req_header("accept", "application/json")
        |> get(~p"/api/v1/me")

      assert json_response(conn, 401)["error"] == "unauthorized"
    end

    test "rejects malformed bearer token", %{conn: conn} do
      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> put_req_header("authorization", "Bearer not-base64!")
        |> get(~p"/api/v1/me")

      assert json_response(conn, 401)["error"] == "unauthorized"
    end
  end

  defp register_user(conn, params) do
    conn
    |> put_req_header("accept", "application/json")
    |> post(~p"/api/v1/register", params)
    |> json_response(201)
    |> Map.fetch!("token")
  end

  defp register_params(journal) do
    unique = System.unique_integer([:positive])

    %{
      "journal_path" => journal.path,
      "username" => "api_user_#{unique}",
      "email" => "api_user_#{unique}@example.com",
      "password" => "password123",
      "password_confirmation" => "password123",
      "given_name" => "Budi",
      "family_name" => "Santoso",
      "affiliation" => "Universitas Contoh",
      "country" => "ID",
      "device_id" => "device-#{unique}"
    }
  end
end
