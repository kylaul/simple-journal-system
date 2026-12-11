defmodule SimpleJournalSystem.Accounts do
  import Ecto.Query

  alias SimpleJournalSystem.Repo
  alias SimpleJournalSystem.Accounts.User
  alias SimpleJournalSystem.Accounts.UserToken
  alias SimpleJournalSystem.Accounts.DeviceBinding
  alias SimpleJournalSystem.Accounts.UserGroup
  alias SimpleJournalSystem.Accounts.UserGroupSetting
  alias SimpleJournalSystem.Accounts.UserGroupStage
  alias SimpleJournalSystem.Accounts.UserUserGroup
  alias SimpleJournalSystem.Accounts.Roles
  alias SimpleJournalSystem.Accounts.Stages
  alias SimpleJournalSystem.Journals
  alias SimpleJournalSystem.Journals.Journal
  alias SimpleJournalSystem.Accounts.UserSetting
  alias SimpleJournalSystem.Audit

  ## Database getters

  # Diubah: mendukung login dengan email ATAU username
  def get_user_by_email(email) do
    get_user_by_email_or_username(email)
  end

  defp get_user_by_email_or_username(login) do
    query =
      from u in User,
        where: u.email == ^login or u.username == ^login,
        limit: 1

    Repo.one(query)
  end

  # Fungsi login utama – hanya mengizinkan user aktif
  def get_user_by_email_and_password(email, password) do
    user = get_user_by_email_or_username(email)

    if user && user.disabled == 0 && verify_password(password, user.hashed_password) do
      maybe_upgrade_hash(user, password)
      user
    else
      nil
    end
  end

  # Verifies password against hash. Supports:
  # - Bcrypt (current)
  # - OJS SHA1 legacy: sha1$salt$hash or plain SHA1
  defp verify_password(password, hashed) do
    cond do
      is_nil(hashed) or hashed == "" ->
        false

      String.starts_with?(hashed, "$2y$") ->
        normalized_hash = String.replace_prefix(hashed, "$2y$", "$2b$")
        Bcrypt.verify_pass(password, normalized_hash)

      String.starts_with?(hashed, "$2b$") or String.starts_with?(hashed, "$2a$") ->
        Bcrypt.verify_pass(password, hashed)

      String.contains?(hashed, "$") ->
        verify_sha1_legacy(password, hashed)

      true ->
        # Plain SHA1 (40 hex chars)
        :crypto.hash(:sha, password) |> Base.encode16(case: :lower) == hashed
    end
  end

  # Verifies OJS legacy SHA1 format: algorithm$salt$hash
  # Common formats:
  # - sha1$salt$hash
  # - sha256$salt$hash
  # - md5$salt$hash
  defp verify_sha1_legacy(password, hashed) do
    parts = String.split(hashed, "$", parts: 3)

    case parts do
      [algo, salt, hash] ->
        computed =
          case algo do
            "sha1" -> :crypto.hash(:sha, salt <> password)
            "sha256" -> :crypto.hash(:sha256, salt <> password)
            "md5" -> :crypto.hash(:md5, salt <> password)
            _ -> :crypto.hash(:sha, salt <> password)
          end

        Base.encode16(computed, case: :lower) == hash

      _ ->
        false
    end
  end

  # Upgrades legacy hash to Bcrypt on successful login.
  defp maybe_upgrade_hash(user, password) do
    hashed = user.hashed_password

    if hashed && !String.starts_with?(hashed, "$2b$") and !String.starts_with?(hashed, "$2a$") and
         !String.starts_with?(hashed, "$2y$") do
      new_hash = Bcrypt.hash_pwd_salt(password)
      user |> Ecto.Changeset.change(hashed_password: new_hash) |> Repo.update()
      :ok
    else
      :ok
    end
  end

  # Fungsi lain tetap seperti bawaan Phoenix (tidak diubah)
  def get_user_by_session_token(token) do
    {:ok, query} = UserToken.verify_session_token_query(token)

    case Repo.one(query) do
      {user, inserted_at} when user.disabled == 0 ->
        {
          Repo.preload(user, user_user_groups: :user_group),
          inserted_at
        }

      _ ->
        nil
    end
  end

  def list_user_groups_for_user(user) do
    UserUserGroup
    |> where(user_id: ^user.user_id)
    |> join(:inner, [uug], ug in UserGroup, on: uug.user_group_id == ug.user_group_id)
    |> select([_uug, ug], ug)
    |> Repo.all()
  end

  ## Session token management (tetap pakai UserToken jika ada)
  def generate_user_session_token(user) do
    {token, user_token} = UserToken.build_session_token(user)
    Repo.insert!(user_token)
    token
  end

  def delete_user_session_token(token) do
    Repo.delete_all(UserToken.by_token_and_context_query(token, "session"))
    :ok
  end

  ## Registration (tetap ada, tapi kita bisa nonaktifkan route-nya)
  def register_user(attrs) do
    %User{}
    |> User.registration_changeset(attrs)
    |> Repo.insert()
  end

  def change_user_registration(%User{} = user, attrs) do
    User.registration_changeset(user, attrs)
  end

  ## API registration and device binding

  @doc """
  Returns the default self-registration group for a journal.

  OJS assigns new users to the default Reader group when they register in a
  journal context. The group must be explicitly configured as default and
  permit self-registration.
  """
  def get_self_registration_group(journal_id, role_id \\ Roles.reader()) do
    Repo.one(
      from g in UserGroup,
        where:
          g.context_id == ^journal_id and g.role_id == ^role_id and g.is_default == 1 and
            g.permit_self_registration == 1,
        order_by: g.user_group_id,
        limit: 1
    )
  end

  @doc """
  Registers an API user atomically.

  The transaction creates the user, stores profile fields in `user_settings`,
  enrolls the user into the journal's default self-registration group, binds
  the device, and issues a session token. Any failure rolls back all changes.
  """
  def register_api_user(attrs) do
    attrs = Map.new(attrs)

    with {:ok, journal} <- fetch_api_journal(attrs),
         {:ok, group} <- fetch_self_registration_group(journal),
         {:ok, device_id} <- fetch_device_id(attrs) do
      user_attrs =
        Map.take(attrs, [
          "username",
          "email",
          "password",
          "password_confirmation",
          "country"
        ])

      locale = journal.primary_locale || "en"

      multi =
        Ecto.Multi.new()
        |> Ecto.Multi.run(:device, fn _repo, _changes ->
          case get_device_binding_by_device_id(device_id) do
            nil -> {:ok, nil}
            _binding -> {:error, :device_already_bound}
          end
        end)
        |> Ecto.Multi.run(:user, fn _repo, _changes ->
          register_user(user_attrs)
        end)
        |> Ecto.Multi.run(:profile, fn _repo, %{user: user} ->
          put_registration_profile(user, attrs, locale)
        end)
        |> Ecto.Multi.run(:group, fn _repo, %{user: user} ->
          enroll_user(user.user_id, group.user_group_id, user.user_id)
        end)
        |> Ecto.Multi.insert(:device_binding, fn %{user: user} ->
          %DeviceBinding{}
          |> DeviceBinding.changeset(%{device_id: device_id, email: user.email})
          |> Ecto.Changeset.put_change(:user_id, user.user_id)
        end)
        |> Ecto.Multi.run(:token, fn _repo, %{user: user} ->
          {:ok, generate_user_session_token(user)}
        end)

      case Repo.transaction(multi) do
        {:ok, %{user: user, token: token}} ->
          {:ok, %{user: user, token: token, group: group, journal: journal}}

        {:error, _step, reason, _changes} ->
          {:error, reason}
      end
    end
  end

  @doc """
  Gets a device binding by its device identifier.
  """
  def get_device_binding_by_device_id(device_id) when is_binary(device_id) do
    Repo.one(from d in DeviceBinding, where: d.device_id == ^device_id)
  end

  @doc """
  Binds a device to a user on login.

  A device that is already bound to another user cannot be reused. If the
  device is not bound yet, it is bound to the given user.
  """
  def bind_device(%User{} = user, device_id, email \\ nil) do
    Repo.transaction(fn ->
      case get_device_binding_by_device_id(device_id) do
        nil ->
          %DeviceBinding{}
          |> DeviceBinding.changeset(%{device_id: device_id, email: email || user.email})
          |> Ecto.Changeset.put_change(:user_id, user.user_id)
          |> Repo.insert()
          |> case do
            {:ok, binding} -> binding
            {:error, changeset} -> Repo.rollback({:device_binding_failed, changeset})
          end

        %DeviceBinding{user_id: user_id} = binding when user_id == user.user_id ->
          binding

        _binding ->
          Repo.rollback(:device_already_bound)
      end
    end)
  end

  @doc """
  Returns profile fields for API responses, preferring the given locale.
  """
  def get_api_profile(%User{} = user, preferred_locale \\ "en") do
    values =
      Repo.all(
        from us in UserSetting,
          where: us.user_id == ^user.user_id,
          order_by: us.user_setting_id
      )
      |> Enum.group_by(& &1.setting_name)
      |> Enum.into(%{}, fn {name, settings} ->
        preferred = Enum.find(settings, &(&1.locale == preferred_locale))
        {name, (preferred || hd(settings)).setting_value}
      end)

    %{
      given_name: values["givenName"],
      family_name: values["familyName"],
      affiliation: values["affiliation"],
      country: values["country"] || user.country
    }
  end

  defp fetch_api_journal(%{"journal_path" => path}) when is_binary(path) do
    case Journals.get_enabled_journal_by_path(path) do
      nil -> {:error, :journal_not_found}
      journal -> {:ok, journal}
    end
  end

  defp fetch_api_journal(%{"journal_id" => journal_id}) when is_binary(journal_id) do
    case Integer.parse(journal_id) do
      {id, ""} -> fetch_api_journal(%{"journal_id" => id})
      _ -> {:error, :journal_not_found}
    end
  end

  defp fetch_api_journal(%{"journal_id" => journal_id}) when is_integer(journal_id) do
    case Journals.get_journal(journal_id) do
      %Journal{enabled: 1} = journal -> {:ok, journal}
      _ -> {:error, :journal_not_found}
    end
  end

  defp fetch_api_journal(_attrs), do: {:error, :journal_required}

  defp fetch_self_registration_group(journal) do
    case get_self_registration_group(journal.journal_id) do
      nil -> {:error, :self_registration_not_permitted}
      group -> {:ok, group}
    end
  end

  defp fetch_device_id(attrs) do
    case Map.get(attrs, "device_id") do
      device_id when is_binary(device_id) ->
        case String.trim(device_id) do
          "" -> {:error, :device_id_required}
          value -> {:ok, value}
        end

      _ ->
        {:error, :device_id_required}
    end
  end

  defp put_registration_profile(user, attrs, locale) do
    profile_fields = [
      {"givenName", "given_name"},
      {"familyName", "family_name"},
      {"affiliation", "affiliation"}
    ]

    Enum.reduce_while(profile_fields, {:ok, user}, fn {setting_name, attr_name}, {:ok, user} ->
      case Map.get(attrs, attr_name) do
        value when is_binary(value) and value != "" ->
          case UserSetting.changeset(%UserSetting{}, %{
                 user_id: user.user_id,
                 locale: locale,
                 setting_name: setting_name,
                 setting_value: value
               })
               |> Repo.insert() do
            {:ok, _setting} -> {:cont, {:ok, user}}
            {:error, changeset} -> {:halt, {:error, changeset}}
          end

        _ ->
          {:cont, {:ok, user}}
      end
    end)
  end

  ## Password updates
  def change_user_password(user, attrs, opts) do
    User.password_changeset(user, attrs, opts)
  end

  def update_user_password(user, password, attrs) do
    user
    |> User.password_changeset(attrs)
    |> User.validate_current_password(password)
    |> Repo.update()
  end

  ## User Group CRUD (D)

  @doc """
  Lists all user groups for a journal.
  """
  def list_user_groups(journal_id) do
    Repo.all(
      from ug in UserGroup,
        where: ug.context_id == ^journal_id,
        order_by: ug.role_id
    )
    |> Repo.preload(:user_group_settings)
  end

  @doc """
  Gets a single user group by ID.
  """
  def get_user_group!(id), do: Repo.get!(UserGroup, id)

  @doc """
  Creates a user group for a journal.
  """
  def create_user_group(attrs) do
    %UserGroup{}
    |> UserGroup.changeset(attrs)
    |> Repo.insert()
  end

  @doc """
  Updates a user group.
  """
  def update_user_group(%UserGroup{} = group, attrs) do
    group
    |> UserGroup.changeset(attrs)
    |> Repo.update()
  end

  @doc """
  Deletes a user group. Prevents deletion if users are assigned.
  """
  def delete_user_group(%UserGroup{} = group) do
    count =
      Repo.one(
        from uug in UserUserGroup,
          where: uug.user_group_id == ^group.user_group_id,
          select: count(uug.user_group_id)
      )

    if count > 0 do
      {:error, :has_assigned_users}
    else
      Repo.delete(group)
    end
  end

  @doc """
  Sets a user group as default for a journal.
  """
  def set_default_group(journal_id, user_group_id) do
    Repo.transaction(fn ->
      from(g in UserGroup, where: g.context_id == ^journal_id)
      |> Repo.update_all(set: [is_default: 0])

      from(g in UserGroup, where: g.user_group_id == ^user_group_id)
      |> Repo.update_all(set: [is_default: 1])
    end)
  end

  ## User Group Settings (D)

  @doc """
  Gets localized settings for a user group.
  """
  def get_user_group_settings(user_group_id, locale \\ "en") do
    Repo.all(
      from ugs in UserGroupSetting,
        where: ugs.user_group_id == ^user_group_id and ugs.locale == ^locale
    )
  end

  @doc """
  Sets a localized setting for a user group.
  """
  def put_user_group_setting(user_group_id, setting_name, setting_value, locale \\ "en") do
    Repo.transaction(fn ->
      existing =
        Repo.one(
          from ugs in UserGroupSetting,
            where:
              ugs.user_group_id == ^user_group_id and ugs.setting_name == ^setting_name and
                ugs.locale == ^locale
        )

      if existing do
        existing |> Ecto.Changeset.change(setting_value: setting_value) |> Repo.update()
      else
        Repo.insert(%UserGroupSetting{
          user_group_id: user_group_id,
          setting_name: setting_name,
          setting_value: setting_value,
          locale: locale
        })
      end
    end)
  end

  ## Stage Assignment (F)

  @doc """
  Sets stages accessible by a user group in a journal.
  """
  def set_stages(user_group_id, journal_id, stage_ids) do
    Repo.transaction(fn ->
      Repo.delete_all(
        from ugs in UserGroupStage,
          where: ugs.user_group_id == ^user_group_id and ugs.context_id == ^journal_id
      )

      Enum.each(stage_ids, fn stage_id ->
        if Stages.valid?(stage_id) do
          Repo.insert!(%UserGroupStage{
            user_group_id: user_group_id,
            context_id: journal_id,
            stage_id: stage_id
          })
        end
      end)
    end)

    {:ok, :stages_updated}
  end

  @doc """
  Gets stages assigned to a user group.
  """
  def stages_for_group(user_group_id) do
    Repo.all(
      from ugs in UserGroupStage,
        where: ugs.user_group_id == ^user_group_id,
        select: ugs.stage_id
    )
  end

  @doc """
  Gets stages assigned to a user group for a specific journal.
  """
  def stages_for_group_in_journal(user_group_id, journal_id) do
    Repo.all(
      from ugs in UserGroupStage,
        where: ugs.user_group_id == ^user_group_id and ugs.context_id == ^journal_id,
        select: ugs.stage_id
    )
  end

  ## User Settings EAV (C)

  @doc """
  Gets a user setting value.
  """
  def get_setting(user, key, locale \\ "en") do
    Repo.one(
      from us in UserSetting,
        where: us.user_id == ^user.user_id and us.setting_name == ^key and us.locale == ^locale,
        select: us.setting_value
    )
  end

  @doc """
  Gets a user setting value with fallback locale.
  """
  def get_setting(user, key, locale, fallback_locale) do
    get_setting(user, key, locale) || get_setting(user, key, fallback_locale)
  end

  @doc """
  Sets a user setting value (upsert).
  """
  def put_setting(user, key, value, locale \\ "en") do
    Repo.transaction(fn ->
      existing =
        Repo.one(
          from us in UserSetting,
            where:
              us.user_id == ^user.user_id and us.setting_name == ^key and us.locale == ^locale
        )

      if existing do
        existing |> Ecto.Changeset.change(setting_value: value) |> Repo.update()
      else
        Repo.insert(%UserSetting{
          user_id: user.user_id,
          setting_name: key,
          setting_value: value,
          locale: locale
        })
      end
    end)
  end

  @doc """
  Gets all settings for a user as a map.
  """
  def get_all_settings(user, locale \\ "en") do
    Repo.all(
      from us in UserSetting,
        where: us.user_id == ^user.user_id and us.locale == ^locale,
        select: {us.setting_name, us.setting_value}
    )
    |> Enum.into(%{})
  end

  @doc """
  Returns user profile map from settings.
  """
  def get_profile(user, locale \\ "en") do
    settings = get_all_settings(user, locale)

    %{
      given_name: settings["givenName"] || settings["firstName"],
      family_name: settings["familyName"] || settings["lastName"],
      affiliation: settings["affiliation"],
      orcid: settings["orcid"],
      country: settings["country"] || user.country,
      email: user.email,
      username: user.username,
      url: user.url,
      phone: user.phone,
      mailing_address: user.mailing_address,
      billing_address: user.billing_address,
      biography: settings["biography"],
      locale: settings["locale"] || locale
    }
  end

  @doc """
  Updates user profile from attrs (uses put_setting for EAV fields).
  """
  def update_profile(user, attrs) do
    eav_fields = [
      "givenName",
      "familyName",
      "affiliation",
      "orcid",
      "country",
      "biography",
      "locale"
    ]

    Repo.transaction(fn ->
      Enum.each(eav_fields, fn field ->
        if Map.has_key?(attrs, field) do
          put_setting(user, field, attrs[field])
        end
      end)

      # Update direct fields on users table
      direct_fields =
        Map.take(attrs, [
          "email",
          "username",
          "url",
          "phone",
          "mailing_address",
          "billing_address"
        ])

      if direct_fields != %{} do
        user
        |> User.changeset(direct_fields)
        |> Repo.update()
      end
    end)
  end

  @doc """
  Suspends a user account (soft disable).
  """
  def suspend_user(user, reason) do
    user |> Ecto.Changeset.change(disabled: 1, disabled_reason: reason) |> Repo.update()
  end

  @doc """
  Activates a suspended user account.
  """
  def activate_user(user) do
    user |> Ecto.Changeset.change(disabled: 0, disabled_reason: nil) |> Repo.update()
  end

  ## User Role Assignment (E)

  @doc """
  Enrolls a user into a user group (role).
  """
  def enroll_user(user_id, user_group_id, changed_by_id) do
    case do_enroll_user(user_id, user_group_id, changed_by_id) do
      {:ok, result} -> result
      other -> other
    end
  end

  defp do_enroll_user(user_id, user_group_id, changed_by_id) do
    Repo.transaction(fn ->
      _user = Repo.get!(User, user_id)
      group = Repo.get!(UserGroup, user_group_id)

      # Check if already enrolled
      existing =
        Repo.one(
          from uug in UserUserGroup,
            where: uug.user_id == ^user_id and uug.user_group_id == ^user_group_id
        )

      if existing do
        {:error, :already_enrolled}
      else
        Repo.insert!(%UserUserGroup{
          user_id: user_id,
          user_group_id: user_group_id,
          date_start: NaiveDateTime.utc_now() |> NaiveDateTime.truncate(:second)
        })

        # Audit log
        Audit.log_enroll(user_id, changed_by_id, user_group_id, group.context_id)
        {:ok, :enrolled}
      end
    end)
  end

  @doc """
  Unenrolls a user from a user group (role).
  """
  def unenroll_user(user_id, user_group_id, changed_by_id) do
    case do_unenroll_user(user_id, user_group_id, changed_by_id) do
      {:ok, result} -> result
      other -> other
    end
  end

  defp do_unenroll_user(user_id, user_group_id, changed_by_id) do
    Repo.transaction(fn ->
      group = Repo.get!(UserGroup, user_group_id)

      deleted =
        Repo.delete_all(
          from uug in UserUserGroup,
            where: uug.user_id == ^user_id and uug.user_group_id == ^user_group_id
        )

      if deleted > 0 do
        # Audit log
        Audit.log_unenroll(user_id, changed_by_id, user_group_id, group.context_id)
        {:ok, :unenrolled}
      else
        {:error, :not_enrolled}
      end
    end)
  end

  @doc """
  Lists all roles for a user across all journals.
  Returns list of %{journal_id:, journal_path:, role_id:, role_name:, group_id:, is_default:}
  """
  def list_user_roles(user_id) do
    Repo.all(
      from uug in UserUserGroup,
        join: ug in UserGroup,
        on: uug.user_group_id == ug.user_group_id,
        join: j in Journal,
        on: ug.context_id == j.journal_id,
        where: uug.user_id == ^user_id,
        select: %{
          journal_id: j.journal_id,
          journal_path: j.path,
          role_id: ug.role_id,
          group_id: ug.user_group_id,
          is_default: ug.is_default == 1,
          date_start: uug.date_start,
          date_end: uug.date_end
        }
    )
    |> Enum.map(fn r ->
      Map.put(r, :role_name, Roles.name(r.role_id))
    end)
  end

  @doc """
  Lists user roles for a specific journal.
  """
  def list_user_roles_in_journal(user_id, journal_id) do
    Repo.all(
      from uug in UserUserGroup,
        join: ug in UserGroup,
        on: uug.user_group_id == ug.user_group_id,
        where: uug.user_id == ^user_id and ug.context_id == ^journal_id,
        select: %{
          role_id: ug.role_id,
          group_id: ug.user_group_id,
          is_default: ug.is_default == 1,
          date_start: uug.date_start,
          date_end: uug.date_end
        }
    )
    |> Enum.map(fn r ->
      Map.put(r, :role_name, Roles.name(r.role_id))
    end)
  end

  @doc """
  Bulk enrolls multiple users into a user group.
  """
  def bulk_enroll(user_ids, user_group_id, changed_by_id) do
    Repo.transaction(fn ->
      _group = Repo.get!(UserGroup, user_group_id)

      results =
        Enum.map(user_ids, fn user_id ->
          case enroll_user(user_id, user_group_id, changed_by_id) do
            {:ok, _} -> {:ok, user_id}
            {:error, :already_enrolled} -> {:skipped, user_id}
            error -> error
          end
        end)

      results
    end)
  end

  ## Admin Users (I)

  @doc """
  Lists all users with search and filter.
  """
  def list_users(filters \\ %{}) do
    query =
      User
      |> where([u], not is_nil(u.user_id))
      |> order_by([u], desc: u.date_registered)

    query =
      if filters[:search] do
        search = "%#{filters[:search]}%"

        from u in query,
          where: ilike(u.email, ^search) or ilike(u.username, ^search)
      else
        query
      end

    query =
      if filters[:role_id] || filters[:journal_id] do
        from u in query,
          join: uug in assoc(u, :user_user_groups),
          join: ug in assoc(uug, :user_group),
          where:
            (is_nil(^filters[:role_id]) or ug.role_id == ^filters[:role_id]) and
              (is_nil(^filters[:journal_id]) or
                 ug.context_id == ^filters[:journal_id])
      else
        query
      end

    query =
      if filters[:disabled] != nil do
        from u in query, where: u.disabled == ^filters[:disabled]
      else
        query
      end

    page = filters[:page] || 1
    per_page = filters[:per_page] || 25

    {results, total} = Repo.paginate(query, page: page, page_size: per_page)

    %{
      users: results,
      total: total,
      page: page,
      per_page: per_page,
      total_pages: div(total + per_page - 1, per_page)
    }
  end

  @doc """
  Gets a user with all their roles across journals.
  """
  def get_user_with_roles(user_id) do
    user = Repo.get!(User, user_id)
    roles = list_user_roles(user_id)
    journals = Journals.list_user_journals(user_id)

    %{
      user: user,
      roles: roles,
      journals: journals
    }
  end

  @doc """
  Updates user roles (enroll/unenroll).
  """
  def update_user_roles(user_id, role_changes, changed_by_id) do
    Repo.transaction(fn ->
      current_roles = list_user_roles(user_id)
      current_group_ids = Enum.map(current_roles, & &1.group_id)

      # Roles to add
      to_add = role_changes[:add] || []

      Enum.each(to_add, fn group_id ->
        unless group_id in current_group_ids do
          enroll_user(user_id, group_id, changed_by_id)
        end
      end)

      # Roles to remove
      to_remove = role_changes[:remove] || []

      Enum.each(to_remove, fn group_id ->
        if group_id in current_group_ids do
          unenroll_user(user_id, group_id, changed_by_id)
        end
      end)

      list_user_roles(user_id)
    end)
  end

  @doc """
  Approves a user account (enables it).
  """
  def approve_user(user_id, changed_by_id) do
    Repo.transaction(fn ->
      user =
        Repo.get!(User, user_id)
        |> Ecto.Changeset.change(disabled: 0, disabled_reason: nil)
        |> Repo.update!()

      Audit.log_approve(user_id, changed_by_id)
      user
    end)
  end

  @doc """
  Rejects/disables a user account.
  """
  def reject_user(user_id, reason, changed_by_id) do
    Repo.transaction(fn ->
      user =
        Repo.get!(User, user_id)
        |> Ecto.Changeset.change(disabled: 1, disabled_reason: reason)
        |> Repo.update!()

      Audit.log_reject(user_id, changed_by_id, reason)
      user
    end)
  end

  @doc """
  Exports users to CSV format.
  """
  def export_users_csv(filters \\ %{}) do
    %{users: results} = list_users(Map.merge(Map.new(filters), %{page: 1, per_page: 10000}))

    headers = [
      "User ID",
      "Username",
      "Email",
      "Disabled",
      "Disabled Reason",
      "Date Registered",
      "Roles",
      "Journals"
    ]

    rows =
      Enum.map(results, fn user ->
        roles = list_user_roles(user.user_id)
        journals = Journals.list_user_journals(user.user_id)
        role_str = Enum.map_join(roles, ", ", fn r -> "#{r.role_name} (#{r.journal_path})" end)
        journal_str = Enum.map_join(journals, ", ", fn j -> j.path end)

        disabled_str = if user.disabled == 1, do: "Yes", else: "No"

        [
          user.user_id,
          user.username,
          user.email,
          disabled_str,
          user.disabled_reason || "",
          user.date_registered,
          role_str,
          journal_str
        ]
      end)

    [headers | rows]
    |> Enum.map(&Enum.join(&1, ","))
    |> Enum.join("\n")
  end
end
