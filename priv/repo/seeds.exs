# The organisation of this instance and the sources that ship with busybody.

alias Busybody.Accounts.Organization
alias Busybody.{Repo, Sources}

organization = Repo.one(Organization) || Repo.insert!(%Organization{name: "My organisation"})
Sources.install_presets(organization)
