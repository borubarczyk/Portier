# Portier

> **In English.** Portier is a self-hosted tool that shows who connects to your servers, from where, to which account and why, and where your network traffic goes. It explains this in plain sentences instead of raw logs. The panel, notifications and reports are available in English: switch the language on the login page, and choose the language of notifications under Settings → Reports. To try it with made-up data, run `docker build -t portier .` and then `docker run --rm -p 8099:8099 -e PORTIER_PASSWORD=demo portier demo`, open `http://localhost:8099` and log in as `admin` with the password `demo`. For a real setup, follow the commands under “Uruchomienie” below. © 2026 borubarczyk. All rights reserved. You may use the program only with the author's express permission, see [LICENSE](LICENSE).

Pokazuje na żywo, kto łączy się z Twoimi serwerami, skąd, na jakie konto i po co, oraz dokąd płynie ruch w sieci. Opisuje to po polsku lub angielsku, zamiast pokazywać surowe logi. Jedno narzędzie zamiast GoAccess i podstawowego podglądu z ntopng.

![Przegląd: stan, alarmy, mapa i zdarzenia na żywo](docs/przeglad.png)

| Sieć połączeń | Skąd to wiemy | Telefon |
|---|---|---|
| ![Graf: kto łączy się z którą maszyną](docs/siec.png) | ![Szczegóły adresu z rozbiciem oceny na punkty](docs/szczegoly.png) | ![Widok na telefonie](docs/telefon.png) |

Zrzuty pochodzą z trybu demo, dane są zmyślone.

## Co potrafi panel

- **Filtr działa wszędzie.** Pole „Szukaj wszędzie” i przycisk „Filtr” zawężają każdy widok: po adresie lub sieci, ocenie, kraju, operatorze, maszynie, koncie, usłudze, stronie, kodzie HTTP i innych. Każdy warunek można odwrócić („nie jest”). Filtr zostaje przy zmianie widoku i zapisuje się w adresie strony. Alarmy i nagłówek na Przeglądzie celowo go ignorują, żeby nie ukryć trwającego ataku.
- **Każdą pozycję można otworzyć:** zdarzenie, adres, konto, stronę, maszynę, połączenie, przepływ, urządzenie, alarm i źródło.
- **Widać, z czego co wynika:** ocena adresu rozbita na punkty, warunek każdego alarmu i oryginalny wpis z logu przy każdym zdarzeniu.
- **Historia połączeń:** kto się połączył, z którym programem, kiedy, na jak długo, ile danych przesłał i czy się zalogował. Gdy czegoś nie da się ustalić, panel pisze dlaczego. Torrenty są zebrane w jednym wierszu.
- **Alarm o usłudze otwartej na internet:** VNC, RDP, baza danych, udziały plików, Docker, WinRM, RPC, Telnet, FTP lub panel programu do torrentów. Rozstrzyga nazwa programu, nie sam port.
- **Otwarte porty:** na czym słucha każda maszyna z agentem, jak groźne to jest, co zrobić i czy ktoś wszedł już na ten port z internetu. Szczegóły niżej.
- **Mapa i sieć połączeń** z przybliżaniem.
- **Co to za ruch**: kliknięcie wstęgi na wykresie mówi, który program przesyła dane, w którą stronę i czy jest się czym przejmować. Program widać na maszynach z agentem.
- **Alarm o skanowaniu**: urządzenie z Twojej sieci zagląda po kolei do portów, innych urządzeń albo adresów w internecie. Ruch w sieci lokalnej widzą agenci i router, gdy ruch przez niego przechodzi.
- **Karta urządzenia**: zużycie w czasie, najczęstsi rozmówcy, programy i alarmy w jednym miejscu.
- **Powiadomienia**: ntfy, e-mail (SMTP), Gotify, Microsoft Teams, Slack, Discord, Telegram i własny webhook, kilka naraz.
- **Łącze z internetem**: opóźnienie i lista przerw. Portier co 10 sekund otwiera i zamyka połączenie z 1.1.1.1, 8.8.8.8 i 9.9.9.9; adresy zmienisz albo wyłączysz to w panelu.
- **Pilnowane urządzenia**: alarm, gdy NAS, kamera albo drukarka znika z sieci na 10 minut.
- **Nowy kraj**: alarm, gdy urządzenie, które łączy się stale z kilkoma krajami, nagle rozmawia z innym.
- **Mapa sieci** z UniFi: co jest podłączone do którego przełącznika i punktu Wi-Fi.
- **Wchodzące i wychodzące osobno**: kto łączy się z Tobą, a z kim łączą się Twoje maszyny.
- **Logowania do aplikacji**: Sonarr, Radarr i Prowlarr z ich plików logów, a prawdziwy adres gościa Portier dopasowuje po czasie do logu proxy. Sesje z Nexterma włączasz w „Źródłach”: agent czyta wtedy z jego bazy tylko tabelę `audit_logs`.
- **Sterowanie Dockerem**: alarm, gdy przez docker-socket-proxy przejdzie polecenie inne niż odczyt.
- **Wyciszanie** wybranej sprawy na dobę, 7 dni, 30 dni albo na stałe.
- **Alarm o wysyłaniu**: gdy urządzenie wyśle w ciągu doby ponad 500 MB (próg zmienisz w panelu) do jednego adresu, którego nie znasz. Wymaga agenta albo NetFlow z routera.
- **Eksport do XLSX** przy każdej większej liście. Liczby i daty są w Excelu liczbami i datami. Zdarzenia i połączenia zapisują się w całości według ustawionych filtrów, najwyżej 20 000 najnowszych.
- **Ustawienia** w jednym miejscu, oddzielone od podglądu, razem z rozmiarem bazy i jej przyrostem.

## Jak to działa

- **Serwer** zbiera zdarzenia, ocenia je i pokazuje panel. Wystarczy jeden.
- **Agent** działa na każdej maszynie z Linuksem lub Windows, sam znajduje logi i wysyła je do serwera.
- **UniFi, router, NAS** wysyłają logi przez syslog, bez agenta. W UniFi wybierz: Settings → CyberSecure → Traffic Logging → Activity Logging (Syslog) → SIEM Server, adres Portiera, port 5514. Bez tego Portier nie wie, co zatrzymuje zapora.

Dane zostają u Ciebie, w katalogu `data`.

## Wypróbuj

Bez podłączania czegokolwiek (dane zmyślone, login `admin`, hasło `demo`):

```sh
docker build -t portier .
docker run --rm -p 8099:8099 -e PORTIER_PASSWORD=demo portier demo
```

## Uruchomienie

Na jednym serwerze z Linuksem:

```sh
cp .env.example .env      # ustaw PORTIER_PASSWORD, PORTIER_TOKEN i PORTIER_NAME
docker compose pull
docker compose up -d
```

Gotowy obraz pobiera się z GitHuba (`ghcr.io`) i nie wymaga logowania. Możesz też zbudować go na miejscu: `docker compose up -d --build`.

**Aktualizacja:** `git pull && docker compose pull && docker compose up -d`

Portier sam sprawdza dwa razy na dobę, czy na GitHubie jest nowsza wersja (można to wyłączyć w „Ustawieniach” → „Aktualizacje”). Żeby aktualizować przyciskiem w panelu, wpisz w `.env` `COMPOSE_PROFILES=aktualizacja` i uruchom `docker compose up -d`. Włącza to osobny kontener z dostępem do Dockera, czyli z pełną władzą nad serwerem. Nie ma on sieci, a panel może go tylko poprosić o start. Gdy nowa wersja nie wstanie, wraca poprzednia. Zmiany w samym `docker-compose.yml` wymagają `git pull`.

**Agenci aktualizują się sami,** po jednej maszynie, gdy tylko serwer ma nową wersję (wyłącznik: „Ustawienia” → „Aktualizacje”, a na jednej maszynie `PORTIER_UPDATE=off`). Agent zainstalowany wcześniej potrzebuje jednej ręcznej aktualizacji.

- Agent pobiera plik z Twojego Portiera, ale uruchamia go tylko wtedy, gdy suma zgadza się z wydaniem w tym repozytorium na GitHubie. Musi więc mieć dostęp do `github.com` i `release-assets.githubusercontent.com`. Bez niego działa dalej w starej wersji, a panel podaje powód.
- Starszej wersji nie przyjmie, a zainstalowanego programu nie nadpisuje.
- Gdy nowa wersja trzy razy nie wystartuje albo w ciągu 5 minut nie dogada się z serwerem, wraca poprzednia, przychodzi alarm, a pozostałe maszyny czekają na Twoją decyzję.
- Kto może publikować w tym repozytorium, może zaktualizować wszystkich agentów. Chroń konto GitHub weryfikacją dwuetapową.

Panel jest pod `http://ADRES_SERWERA:8099`. Uruchomi się tam także agent tej maszyny.

Na górze „Ustawień” lista **Pierwsze kroki** sama sprawdza, co już działa, i prowadzi do reszty. W polach z podpowiedzią klawisz Tab (na telefonie „Wstaw”) wpisuje proponowany adres.

**Kolejne maszyny:** w panelu otwórz „Ustawienia” → „Maszyny i tokeny”, wpisz nazwę maszyny i skopiuj gotowe polecenie dla Linuksa (usługa systemd, bez Dockera) lub Windows Server.

**UniFi:**
1. W ustawieniach UniFi Network włącz wysyłanie logów do serwera SIEM: adres Portiera, port 5514. Stąd biorą się logowania administratorów, zagrożenia i zapora.
2. Utwórz klucz API w UniFi Network (Settings, Control Plane, Integrations; nazwy zależą od wersji), a w panelu otwórz „Ustawienia” → „Integracje” i podaj adres konsoli oraz klucz. Urządzenia w sieci dostaną wtedy swoje nazwy, a o nowych przyjdzie powiadomienie.

**Cokolwiek innego:** skieruj syslog na port 5514 (UDP lub TCP).

## Co rozpoznaje

| Skąd | Co |
|---|---|
| Nginx Proxy Manager, nginx, Apache, Caddy, Traefik | odwiedzane strony, szukanie luk, próby logowania |
| Linux | SSH, sudo |
| Windows Server | sesje RDP, SSH, nieudane logowania |
| qBittorrent | logowania do panelu: skąd, na jakie konto, z jakim wynikiem |
| VNC na Windows (TightVNC, UltraVNC, RealVNC) | udane i nieudane logowania |
| Kontenery Dockera | logowania w aplikacjach, np. Keycloak, Guacamole, Vaultwarden |
| Ruch sieciowy (Linux) | prędkość, rozmowy, zużycie danych, nazwy stron |
| Połączenia TCP | kto jest podłączony teraz i który program łączy się na zewnątrz |

W nieznanym logu Portier szuka adresu, konta i słów mówiących o udanym lub nieudanym logowaniu. Linie, których nie rozumie, widać w „Źródłach”: pogrupowane według wzoru, z wyjaśnieniem, czego dotyczą. Źródła bez informacji o dostępie można tam pominąć i agent przestanie je wysyłać.

**Panel torrentów i VNC** działają bez ustawień. Agent sam znajduje log qBittorrenta w katalogach domowych i w kontenerach, a wysyła z niego tylko linie o logowaniu, bez nazw torrentów. Zdarzenia VNC bierze z Dziennika zdarzeń Windows. Samego połączenia z VNC Portier nie nazywa logowaniem, a gdy wyniku nie ma w logach, mówi to wprost. x11vnc i TigerVNC nie zapisują wyniku razem z adresem, więc przy nich widać tylko połączenie. Log qBittorrenta po arabsku, persku i litewsku nie jest rozpoznawany.

Rozpoznaje też blokady CrowdSec i żądania w logach HAProxy, w tym docker-socket-proxy.

## Kto może wejść do panelu

Są dwie role: **admin** może wszystko, **podgląd** tylko patrzy (nie zmienia adresów, nie widzi tokenu agentów ani kont).

- **Konta lokalne:** pierwsze to `admin` z hasłem `PORTIER_PASSWORD`. Przy pierwszym logowaniu trzeba zeskanować kod QR i włączyć MFA. Kolejne konta dodaje admin w „Ustawieniach” → „Użytkownicy”.
- **Zgubiony telefon lub hasło:** `docker exec portier portier reset admin` wypisze nowe hasło i wyzeruje MFA.
- **Keycloak:** utwórz klienta OpenID Connect z adresem powrotu `https://ADRES_PORTIERA/auth/callback` i role `portier-admin` oraz `portier-podglad`. Uzupełnij `OIDC_*` i `PORTIER_PUBLIC_URL` w `.env`. MFA dla tych kont ustawiasz w Keycloak. Odebranie roli działa najpóźniej po 12 godzinach.

### Ochrona panelu

„Ustawienia” → „Bezpieczeństwo”. Ograniczenia dostępu są domyślnie wyłączone i panel nie pozwoli włączyć takiego, które odcięłoby Ciebie. Agentów, instalatora, syslogu i kafelka nie dotyczą.

- **Wymagaj HTTPS:** najpierw dodaj Portiera w Nginx Proxy Manager (Proxy Host: http, adres serwera, port 8099, certyfikat, Force SSL), wejdź przez `https://` i kliknij przycisk. Portier zaufa temu proxy, bo tylko wtedy może wierzyć w jego nagłówki. Przeglądarka zapamięta HTTPS dla tej nazwy na 30 dni, także dla innych usług pod tą samą nazwą.
- **Agenci po HTTP** działają dalej, ale ich dane i token nie są szyfrowane. Żeby to zmienić, ustaw im `PORTIER_URL=https://…`.
- **Wylogowanie po bezczynności:** domyślnie po 12 godzinach. Otwarta karta, która tylko się odświeża, nie liczy się jako używanie. Na ekran, który ma wisieć na ścianie, wybierz „Wyłączone”.
- **Panel tylko z tych sieci**, np. domowej i VPN. Za Nginx Proxy Managerem nie jest to twarda zapora wewnątrz domu: przyjmuje on od urządzeń z sieci lokalnej nagłówek `X-Real-IP`, więc mogą podać się za inny adres. Gości z internetu to nie dotyczy.
- **Aktywne sesje i dziennik działań:** kto jest zalogowany, kto próbował wejść i co zmieniono.
- **Gdy stracisz dostęp:** `docker exec portier portier reset-ochrona` wyłącza wymaganie HTTPS i ograniczenie sieci. Konta i MFA zostają. Wejdź potem przez adres IP.

## Tokeny maszyn

Każda maszyna dodana w panelu dostaje własny token. Może nim wysyłać dane tylko pod swoją nazwą, a Ty możesz go w każdej chwili odebrać. Gdy wszystkie maszyny mają już własne, wyłącz w „Ustawieniach” wspólny token z `.env`.

## Kopia zapasowa

- **Codziennie** Portier zapisuje kopię ustawień do `data/kopie` (konta, tokeny, urządzenia, oceny) i trzyma 14 ostatnich. Ten katalog leży na tym samym dysku, więc kopiuj go też w inne miejsce, np. na NAS.
- **Ręcznie:** „Ustawienia” → „Baza i kopie”, same ustawienia albo wszystko z historią.
- **Przywracanie:**

```sh
docker compose stop portier
docker compose run --rm -v "$PWD/kopia.zip:/kopia.zip:ro" portier restore /kopia.zip
docker compose up -d
```

Dotychczasowe dane zostają w `data/przed-przywroceniem-…`. Pliki kopii zawierają dane do logowania, więc trzymaj je w bezpiecznym miejscu. Pliku `.env` w nich nie ma.

## Aplikacja na telefon i kafelek

- **Telefon:** otwórz Portiera przez HTTPS, kliknij swoją nazwę i „Zainstaluj aplikację”. Na iPhonie: Udostępnij → Do ekranu początkowego. Bez HTTPS przeglądarka pozwoli najwyżej na skrót.
- **Strona domowa (Homepage):** „Ustawienia” → „Strona domowa” pokaże gotowy fragment `services.yaml`.

## Ruch na żywo

Widok „Ruch sieciowy” pokazuje prędkość na żywo, wykres **skąd dokąd** płyną dane i ile zużyło każde urządzenie. Mierzy to agent: na Linuksie z nagłówków pakietów, na Windows z liczników jądra (ETW). Treści nie czyta.

- **Wykres skąd dokąd:** teraz albo z wybranego okresu, z podziałem na adresy docelowe, strony lub kraje. Im grubsza wstęga, tym więcej danych. Czerwone prowadzą do adresów, które wcześniej atakowały. Kliknij źródło, żeby zostawić tylko je.

Skąd brać ruch (wybierz jedno, przy obu wybierasz źródło na liście „Maszyna”):

| Sposób | Co widać | Co trzeba zrobić |
|---|---|---|
| Agent, domyślnie | tylko maszynę, na której działa | nic |
| NetFlow z routera | ruch przechodzący przez router, czyli całą sieć z internetem | włączyć eksport w routerze |
| Port lustrzany | wszystko, co skopiuje przełącznik | osobna karta sieciowa i jej nazwa w `PORTIER_NET` |

**NetFlow w UniFi (np. UCG Max):** Settings → CyberSecure → Traffic Logging → NetFlow (IPFIX). Adres Portiera, port 2055, wersja 10, próbkowanie wyłączone. Skróć „Timeout”, np. do 1 minuty, bo o tyle spóźnia się obraz. Według Ubiquiti ta funkcja wymaga pamięci (SSD) w bramie. Nazwy menu zależą od wersji.

- **IPv6:** jeśli masz je w domu, wpisz swój prefiks w `PORTIER_LAN`. Bez tego ruch IPv6 z routera nie będzie policzony.
- **Duży ruch:** osobno zapisuje się do 5000 największych rozmów na godzinę, a po dwóch dobach 500. Resztę Portier sumuje jako „Pozostałe adresy”. Własny test obciążenia: `tools/obciazenie`.
- **NetFlow a agent:** router podaje adresy i ilość danych, bez nazw stron. Nazwy pojawią się, jeśli agent działa na serwerze z AdGuard, bo widzi tam odpowiedzi DNS.
- **Prywatność:** agent czyta nagłówki pakietów i nazwy domen z DNS oraz TLS. Treści nie zapisuje.
- **Windows** wymagałby dodatkowego sterownika, więc tam jest tylko lista połączeń.
- Portier nie rozpoznaje setek protokołów jak ntopng, tylko nazwy domen i typowe porty.
- Historia ma dokładność do godziny. Po dwóch dobach znikają z niej połączenia, które przesłały mniej niż 100 kB na godzinę.

## Otwarte porty

Nic nie trzeba włączać: agent na Linuksie i Windows raz na minutę przysyła listę portów. Starszego agenta trzeba zaktualizować, a panel pokaże którego.

- **Dostęp z internetu** oceniamy tylko z historii połączeń. „Potwierdzone” znaczy, że z publicznego adresu ktoś się już połączył. Brak takiego połączenia nie dowodzi, że port jest zamknięty. Portier nie skanuje z zewnątrz i nikogo o to nie pyta.
- **Kontenery:** widać port na maszynie, nie ten w środku. Dane pochodzą z plików Dockera, więc działa to też bez `docker-proxy`. Nie widać portów przekazywanych regułami zapory spoza Dockera (np. Kubernetes) ani kontenerów z własnym adresem w sieci.
- **UDP:** widać port, ale nie wiadomo, kto się z nim łączył. Portów UDP z zakresu tymczasowego (na Linuksie zwykle od 32768, na Windows od 49152) nie pokazujemy, chyba że to usługa systemu, Dockera albo program słuchający tam też po TCP.
- **Alarm** przychodzi raz, gdy pojawi się nowy port wysokiego ryzyka. Przez pierwszą dobę Portier tylko zapamiętuje to, co już działa. Port, który ma być otwarty, admin oznacza w szczegółach przyciskiem „Tak ma być”.

## Kody odpowiedzi

Widok „Strony” pokazuje, co serwer odpowiedział na każde żądanie (200, 301, 400, 404, 502…): w czasie, według stron i pojedynczo, z filtrem po kodzie i stronie. Kod widać też w liście zdarzeń i w szczegółach adresu.

## Certyfikaty stron

Portier sam bierze z logów serwera WWW domeny, z których ktoś naprawdę korzysta, i raz na dobę czyta ich certyfikaty. Nic nie trzeba ustawiać. Alarm przychodzi 21, 7 i 1 dzień przed końcem, po wygaśnięciu i gdy certyfikat jest wystawiony na inną nazwę, a po odnowieniu zamyka się sam. Przy certyfikatach krótszych niż 84 dni progi są odpowiednio mniejsze. Let's Encrypt odnawia się zwykle około 30 dni przed końcem, więc alarm na 21 dni oznacza, że automatyczne odnowienie chyba nie działa.

Lista jest w widoku „Strony”. W „Ustawieniach” → „Certyfikaty” dodasz stronę spoza logów (np. `nas.example.com:5001`) i wyłączysz te, które Cię nie obchodzą.

- **Nowa domena** trafia na listę po 3 udanych żądaniach z zaufanego adresu albo po 20 z dowolnych, rozłożonych na ponad dobę. Śledzonych jest do 50 domen z logów.
- **Sieć domowa:** nazwa z logów może prowadzić do prywatnego adresu tylko wtedy, gdy to maszyna z agentem. Inne dodaj ręcznie.
- **Serwer Portiera łączy się z tymi stronami** na porcie 443 i kończy na powitaniu TLS. Nie wysyła żadnego żądania.

## AdGuard i Pi-hole

W panelu otwórz „Ustawienia” → „Integracje” → „Dodaj AdGuard” i podaj adres, login oraz hasło. Portier sprawdzi połączenie i zacznie od razu, bez restartu. Możesz dodać kilka serwerów. Hasło zostaje w bazie Portiera i trafia do kopii zapasowych. Kto woli plik, może użyć `ADGUARD_URL`, `ADGUARD_USER` i `ADGUARD_PASSWORD` w `.env`.

Portier pokaże nazwy stron zamiast adresów, także przy ruchu z NetFlow, oraz o co pytało każde urządzenie i co zablokowano. Historię zapytań widzi tylko admin i znika ona po 7 dniach.

**Pi-hole** (od wersji 6) dodasz w tym samym miejscu, Portier sam go rozpozna. Podaj hasło do panelu, a przy weryfikacji dwuetapowej hasło aplikacji. Pi-hole nie podaje, pod jakim adresem IP jest strona, więc nazwy stron przy adresach będą rzadsze niż z AdGuarda.

## Nazwy komputerów z DNS

W „Ustawieniach” → „Integracje” → „Nazwy komputerów z DNS” wskaż serwer DNS, np. kontroler domeny. Portier zapyta go o nazwę każdego lokalnego adresu, tak jak `nslookup ADRES SERWER`, i będzie odświeżał ją co godzinę.

- Serwerów może być do pięciu. Portier pyta po kolei i kończy na pierwszym, który zna nazwę.
- Kontroler domeny musi mieć strefę wyszukiwania wstecznego. Instrukcja jest w panelu.
- O adresy z internetu Portier sam nie pyta. Możesz to zrobić ręcznie w szczegółach adresu.
- Gdy nazw jest kilka, wygrywa Twoja z książki adresowej, potem od agenta i z UniFi, potem z DNS, a na końcu z AdGuarda lub Pi-hole.
- Jeśli komputery pytają kontroler domeny, a dopiero on AdGuarda, to AdGuard widzi zwykle tylko adres kontrolera i nie powie, kto o co pytał.

## Blokowanie adresów (CrowdSec)

Jeśli masz CrowdSec, zablokujesz adres przyciskiem w jego szczegółach: na 1, 7 lub 30 dni. Portier dopisuje tylko decyzję, a ruch zatrzymuje **bouncer** CrowdSec; bez niego blokada nic nie zmienia. Portier sam nikogo nie blokuje.

1. Otwórz „Ustawienia” → „Integracje” → „CrowdSec” i skopiuj gotowe polecenie `docker exec crowdsec cscli machines add …`. Uruchom je na serwerze z CrowdSec.
2. Kliknij „Sprawdź i zapisz”. Hasło jest już wpisane, a adresu Portier poszuka sam. Gdy CrowdSec działa w innej sieci Dockera, instrukcja obok formularza pokaże, jak je połączyć.

- **Lista blokad:** „Adresy” → „Blokady”. Są tam też decyzje samego CrowdSec. Wspólnej listy społeczności nie pokazuje, bo jest ogromna, ale w szczegółach adresu widać, czy na niej jest.
- **Czego nie zablokujesz:** adresów lokalnych, swoich maszyn, adresów oznaczonych jako znane oraz tych, z których ktoś właśnie korzysta z panelu. W IPv6 blokada obejmuje sieć /64, czyli zwykle jednego abonenta.
- **Proxy przed Portierem** musi przekazywać `X-Forwarded-For` lub `X-Real-IP`, inaczej Portier nie rozpozna Twojego adresu. Nginx Proxy Manager robi to sam.
- **Ślad:** kto, kiedy i co zablokował lub odblokował, zostaje na stałe w szczegółach adresu.

## Ocena adresów

- **Automatyczna:** wynika z zachowania i z czasem słabnie. Po każdych 3 dniach spokoju (`PORTIER_FADE`) podejrzenia tracą połowę wagi.
- **Ręczna:** w szczegółach adresu wybierz Znany, Zwykły, Podejrzany lub Atakuje. Taka ocena nie zmienia się sama, zapisuje się w `data/adresy.yaml` i można ją nadać całej sieci.

## Listy zagrożeń

Raz na dobę Portier pobiera publiczne listy i porównuje z nimi adresy u siebie. Żaden adres nie wychodzi na zewnątrz. Listy działają od razu, a wyłączysz je w „Ustawieniach” → „Ocena i alarmy”.

| Lista | Co zawiera | Punkty |
|---|---|---|
| [IPsum](https://github.com/stamparm/ipsum) | adresy obecne na co najmniej 3 listach skanerów i napastników | 20 |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | sieci należące do przestępców | 25 |
| [Sieć Tor](https://check.torproject.org/api/bulk) | wyjścia z sieci Tor, tylko informacja | 0 |

Sama lista daje najwyżej ocenę „Podejrzany” i nie zmienia ocen ręcznych ani zaufanych adresów. Gdy pobieranie się nie uda albo plik wygląda na uszkodzony, działa poprzednia wersja. Serwer musi mieć wyjście HTTPS do `raw.githubusercontent.com`, `www.spamhaus.org` i `check.torproject.org`.

## Kiedy alarmuje

- udane logowanie po serii nieudanych prób albo z adresu, który sam oznaczysz jako groźny
- logowanie z nowego, nieoznaczonego adresu publicznego
- logowanie o porze, o której dane konto nigdy się nie logowało (po dwóch tygodniach i 20 logowaniach)
- urządzenie wysyła dużo więcej danych niż zwykle: ponad 200 MB w godzinę, 10 razy więcej niż typowo i 2 razy więcej niż dotychczasowy rekord (po dwóch dobach obserwacji)
- w sieci pojawiło się nowe urządzenie
- certyfikat strony kończy się, wygasł albo jest na inną nazwę
- na maszynie pojawił się nowy otwarty port wysokiego ryzyka, np. bazy danych
- maszyna z agentem milczy od 5 minut
- nowa wersja agenta nie zadziałała i wróciła poprzednia
- serwer odpowiedział powodzeniem na prośbę o poufny plik, np. `.env`
- Twój program łączy się z adresem, który wcześniej atakował albo jest na liście zagrożeń (nie dotyczy torrentów)
- urządzenie w sieci lokalnej zachowuje się jak napastnik
- UniFi zgłosiło zagrożenie

Alarmy trafiają do panelu, a po podłączeniu ntfy w „Ustawieniach” także na telefon. Zaufane adresy nie alarmują, z wyjątkiem spraw dotyczących Twojej sieci: nowego urządzenia, nietypowego wysyłania i ciszy agenta. Ocena opiera się na stałych regułach, nie na modelu AI.

**Nowe urządzenia** rozpoznaje po adresie sprzętowym (MAC), nie po IP. Dane bierze z UniFi, a bez niego z agenta na Linuksie, który widzi tylko urządzenia rozmawiające z jego serwerem. Przez pierwszą dobę, także po podłączeniu UniFi w panelu, zapamiętuje domowników po cichu. Listę, potwierdzanie i nazwy znajdziesz w widoku „Urządzenia”. Telefony z ukrytym adresem Wi-Fi mogą po zmianie ustawień pojawić się jako nowe.

**Raport dzienny** przychodzi na ntfy o 8:00; godzinę zmienisz w „Ustawieniach”. Podgląd i wysłanie od razu: przycisk „Raport z doby” na ekranie głównym.

**Raport tygodniowy (PDF)** powstaje sam w każdy poniedziałek o 8:00 i obejmuje siedem poprzednich dni. Jest napisany dla osoby nietechnicznej: ogólna ocena, najważniejsze liczby w porównaniu z poprzednim tygodniem, alarmy, logowania z nowych miejsc, najgroźniejsze adresy, usługi otwarte na internet i lista rzeczy do zrobienia. Pobierzesz go w „Ustawieniach” → „Raporty”; tam też zmienisz dzień i godzinę albo utworzysz raport od razu. Pliki leżą w `data/raporty`, po 12 ostatnich. Gdy podłączone jest ntfy, przychodzi krótkie powiadomienie. Sam plik trafi na telefon tylko, gdy to włączysz, bo zawiera adresy i nazwy kont. Raport pominięty przez wyłączony serwer powstanie po jego uruchomieniu.

## Warto wiedzieć

- **Nie wystawiaj portu 8099 do internetu.** Używaj go w sieci lokalnej, przez VPN albo przez proxy z HTTPS. Panel pokazuje wrażliwe dane i token agentów.
- **Agent widzi cały system.** Działa jako root i czyta pliki tylko do odczytu, a także nagłówki pakietów. To nadal duże zaufanie. Pomiar ruchu wyłącza `PORTIER_NET=off`.
- **Prawdziwy adres gościa.** Jeśli przed nginx stoi Cloudflare lub inne proxy, skonfiguruj `real_ip` w nginx. Inaczej wszyscy będą mieli adres tego proxy.
- **Guacamole i Nexterm.** Serwer docelowy widzi adres bramki, nie osoby. Osobę widać w logach samej bramki.
- **Bardzo krótkie połączenia** (poniżej 3 sekund) mogą nie trafić na listę połączeń. Logi stron i logowań są kompletne.
- **Geolokalizacja jest przybliżona** i działa lokalnie, więc adresy nie są nigdzie wysyłane.
- **Windows z włączonym NLA** nie odróżnia nieudanego RDP od nieudanego wejścia na udziały, stąd nazwa „Windows (RDP lub udziały)”.

## Ustawienia

AdGuard, UniFi i ntfy najwygodniej ustawić w panelu, w „Ustawieniach”. Ustawienia UniFi i ntfy z panelu mają pierwszeństwo przed `.env`. Klucze i hasła leżą w bazie Portiera i trafiają do kopii zapasowych; panel ich nie pokazuje. Pozostałe ustawienia są opisane w `.env.example`. Książka adresowa to `data/adresy.yaml`; można ją zmieniać ręcznie lub w panelu:

```yaml
addresses:
  - {ip: 192.168.1.0/24, name: Dom, group: Dom, trusted: true}
  - {ip: 203.0.113.7, name: Biuro, group: Praca, trusted: true}
```

Bez Dockera: `go build -o portier . && PORTIER_PASSWORD=… ./portier server`. Bazy geolokalizacji (pliki `.mmdb` pobierane w `Dockerfile`) umieść wtedy w katalogu `geo`.

Testy: `go test ./...`

Język panelu (polski lub angielski) wybiera się na ekranie logowania i w „Ustawieniach” → „Moje konto”, a język powiadomień i raportów w „Ustawieniach” → „Raporty”. Teksty w kodzie piszemy po polsku, a tłumaczenie dopisujemy w `web/en.json`: miejsca na treść to `{0}`, a `{!0}` po prawej stronie zostawia nazwę bez tłumaczenia. Brakujące teksty wypisuje `go test ./internal/server -run TestTlumaczenia`.

Dane geolokalizacyjne: [DB-IP](https://db-ip.com) (CC BY 4.0). Mapa: Natural Earth. Krój pisma: Archivo (OFL). Producenci urządzeń: IEEE przez oui-data (BSD-2-Clause). Listy zagrożeń: IPsum (Unlicense), The Spamhaus Project (DROP), The Tor Project.

## Układ katalogów

| Katalog | Co zawiera |
|---|---|
| `cmd/portier` | start programu |
| `internal/server` | serwer: rozpoznawanie logów, ocena, baza, API |
| `internal/agent` | agent na Linuksa i Windows |
| `internal/proto` | to, co agent i serwer mają wspólne |
| `web` | panel |
| `install` | instalatory agenta i aktualizator |
| `docs` | zrzuty ekranu |

## Licencja

© 2026 borubarczyk. Wszelkie prawa zastrzeżone. Z programu można korzystać tylko za wyraźną zgodą autora, szczegóły w pliku [LICENSE](LICENSE). Cudze biblioteki i dane mają własne licencje: [web/licencje.txt](web/licencje.txt).
