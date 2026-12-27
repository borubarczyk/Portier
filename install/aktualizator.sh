#!/bin/sh
# Aktualizator Portiera. To jedyny kontener z dostępem do Dockera, dlatego nie
# ma sieci i umie jedno: pobrać nowy obraz i uruchomić usługi od nowa. Panel
# może go tylko poprosić o start (plik „prosba”), bez żadnych parametrów.
set -u
D=/aktualizacja
C=portier
CLI=docker:29-cli

stan() { echo "$1|$2" > $D/stan.tmp && mv $D/stan.tmp $D/stan; echo "$1: $2"; }
label() { docker inspect -f "{{index .Config.Labels \"com.docker.compose.$1\"}}" $C; }

zdrowy() {
  n=0
  while [ $n -lt 60 ]; do
    docker exec $C portier health >/dev/null 2>&1 && return 0
    n=$((n + 1)); sleep 3
  done
  return 1
}

wykonaj() {
  img=$(docker inspect -f '{{.Config.Image}}' $C) && old=$(docker inspect -f '{{.Image}}' $C) || { stan blad "Nie znalazłem kontenera $C."; return 1; }
  set -- -p "$(label project)"
  oifs=$IFS; IFS=,
  for f in $(label project.config_files); do set -- "$@" -f "$f"; done
  IFS=$oifs
  uslugi=$(docker compose "$@" config --services | grep -x -e portier -e agent)
  stan trwa "Pobieram nową wersję"
  # shellcheck disable=SC2086
  docker compose "$@" pull $uslugi || { stan blad "Nie udało się pobrać nowej wersji. Działa dotychczasowa."; return 1; }
  if [ "$(docker image inspect -f '{{.Id}}' "$img")" = "$old" ]; then stan gotowe "To już najnowsza wersja."; return 0; fi
  stan trwa "Uruchamiam nową wersję"
  # shellcheck disable=SC2086
  if docker compose "$@" up -d --no-build $uslugi && zdrowy; then
    docker image rm "$old" >/dev/null 2>&1
    stan gotowe "Nowa wersja działa."
    return 0
  fi
  stan trwa "Nowa wersja nie wstała, wracam do poprzedniej"
  docker tag "$old" "$img"
  # shellcheck disable=SC2086
  if docker compose "$@" up -d --no-build --pull never $uslugi && zdrowy; then stan blad "Nowa wersja nie uruchomiła się, więc działa poprzednia."
  else stan blad "Nie udało się uruchomić ani nowej, ani poprzedniej wersji. Sprawdź: docker logs $C"; fi
  return 1
}

if [ "${1:-}" = wykonaj ]; then wykonaj; exit; fi

rm -f $D/prosba
trap 'exit 0' TERM INT
while :; do
  touch $D/zyje
  if [ -f $D/prosba ]; then
    rm -f $D/prosba
    dir=$(label project.working_dir)
    if [ -z "$dir" ]; then stan blad "Portier nie został uruchomiony przez docker compose."
    else
      stan trwa "Zaczynam"
      # osobny kontener, bo ścieżki w docker-compose.yml muszą być takie same jak na serwerze
      docker run -d --rm --name portier-aktualizacja --network none --volumes-from "$(hostname)" -v "$dir:$dir:ro" -w "$dir" $CLI sh /aktualizator.sh wykonaj >/dev/null ||
        stan blad "Nie udało się uruchomić aktualizacji."
    fi
  fi
  sleep 3 & wait $!
done
