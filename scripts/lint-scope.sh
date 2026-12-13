#!/usr/bin/env bash
set -euo pipefail

# Print the projects that a change of the paths on stdin can break the lint
# of, one per line: the project of each path, and each project that depends
# on one of them through a Cargo path or an npm `file:` link. A path outside
# every project, such as Cargo.lock, selects every project.
#
# Usage: git diff --name-only A B | lint-scope.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

REPO_ROOT="$ROOT"
# shellcheck source=scripts/lib/extension.sh
. "$ROOT/scripts/lib/extension.sh"

mapfile -t PROJECTS < <(discover_projects)

# Whether $1 names a project.
is_project() {
	local project
	for project in "${PROJECTS[@]}"; do
		if [ "$project" = "$1" ]; then
			return 0
		fi
	done
	return 1
}

declare -A selected=()
while IFS= read -r path; do
	if [ -z "$path" ]; then
		continue
	fi

	head="${path%%/*}"
	if [ "$head" != "$path" ] && is_project "$head"; then
		selected[$head]=1
	else
		printf '%s\n' "${PROJECTS[@]}"
		exit 0
	fi
done

if [ "${#selected[@]}" -eq 0 ]; then
	exit 0
fi

declare -A dependencies=()
for project in "${PROJECTS[@]}"; do
	dependencies[$project]="$({
		extension_dependencies "$project"
		extension_npm_dependencies "$project"
	} | tr '\n' ' ')"
done

# Select each dependent of a selected project, until a pass selects none.
grown=1
while [ "$grown" -eq 1 ]; do
	grown=0
	for project in "${PROJECTS[@]}"; do
		if [ -n "${selected[$project]:-}" ]; then
			continue
		fi

		for dependency in ${dependencies[$project]}; do
			if [ -n "${selected[$dependency]:-}" ]; then
				selected[$project]=1
				grown=1
				break
			fi
		done
	done
done

for project in "${PROJECTS[@]}"; do
	if [ -n "${selected[$project]:-}" ]; then
		printf '%s\n' "$project"
	fi
done
