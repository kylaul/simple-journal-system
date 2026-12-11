defmodule SimpleJournalSystem.Repo.Migrations.CreateDeviceBindings do
  use Ecto.Migration

  def change do
    create table(:device_bindings) do
      add :device_id, :string, null: false

      add :user_id,
          references(:users,
            column: :user_id,
            type: :bigint,
            on_delete: :delete_all
          ),
          null: false

      add :email, :string

      timestamps(type: :utc_datetime)
    end

    create unique_index(:device_bindings, [:device_id])
    create index(:device_bindings, [:user_id])
  end
end
