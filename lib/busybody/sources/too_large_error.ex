defmodule Busybody.Sources.TooLargeError do
  @moduledoc "A feed sent more than busybody accepts."

  defexception message: "the feed is too large"
end
