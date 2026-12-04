# The shared recipes: format, lint, test, and bump, for every language. They
# come from the monorepo repository, https://github.com/larry0x/monorepo, and
# `just sync-tools` copies them into base.just. This file holds the recipes of
# this repository alone, and replaces a shared recipe by defining one of the
# same name.
import 'base.just'
