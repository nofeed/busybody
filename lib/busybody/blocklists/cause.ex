defmodule Busybody.Blocklists.Cause do
  @moduledoc "Why a blocklist is computed, or changed."

  @type t ::
          :fetch
          | :rescoring
          | :withdrawal
          | :restoring
          | :edit
          | :never_block
          | :false_positive
          | :expiry
          | :acceptance

  @spec all() :: [t()]
  def all do
    [
      :fetch,
      :rescoring,
      :withdrawal,
      :restoring,
      :edit,
      :never_block,
      :false_positive,
      :expiry,
      :acceptance
    ]
  end
end
