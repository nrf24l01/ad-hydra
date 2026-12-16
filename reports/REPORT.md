# Hydra — код-ревью

Проверено пятью ревьюерами (волна 1) и пятью независимыми проверяющими (волна 2), модель deepseek-v4.1-flash-1017. Код читался, ничего не запускалось. Полные отчёты волн: `wave1/`, `wave2/`.

**Итог:** 80 находок первой волны → **58 подтверждено**, 14 частично (дефект есть, масштаб или причина уточнены), 6 опровергнуто, 2 подтверждены как асимметрия, но недостижимы на текущем пути (помечены). Из 50 замечаний «что доработать» обоснованны 41; в отчёт включены 43, включая уточнённые проверяющими.

Как читать: каждая строка — `файл:строка`, что происходит и чем кончается. «Вручную» — требует проверки на живой системе, чтением не решается.

## Статус на коммите `8e5553d` (2026-12-12, после удаления Proxy)

Сверено с кодом повторно. **Исправленных находок нет.** 10 находок стали неприменимы — код, в котором они были, удалён вместе с Proxy: «чекер + forwarding», три пункта по `favorites.rs` (мьютекс, вечный `pending`, ложный 409), `poll_history` в WebSocket, лимит входа WASM, запас 16 КиБ в rewrite, мьютекс журнала подмен, восстановление буфера HTTP-декодера, индекс `CRLF`. Остальные 61 — на тех же местах.

---

## Критично — чинить первым

### 1. `drop_datagram` в INLINE не блокирует
`apps/hydra-guard/src/enforcement/inline/mod.rs:324`
`if let Some(hydra_domain::Action::DropPacket) = evaluation.action`
Вердикт Drop ставится только для `DropPacket`. Правило `drop_datagram` на UDP-сервисе компилируется, применяется, Core получает ACK, счётчик попаданий растёт — но срабатывает ветка `action.is_some() → Accept`, датаграмма уходит. UI показывает блокировки, которых нет. SPEC (`SPEC.md:172`) обещает, что `drop_datagram` реализован.
Фикс: маппить `DropDatagram → Drop` для datagram-скоупа либо отвергать `drop_datagram` в capability для INLINE.

### 2. INLINE разваливается на первой же итерации после активации
`apps/hydra-guard/src/enforcement/inline/ruleset.rs:424-439`, `lifecycle.rs:222-225`
`{"add": {"counter": {"name": "lease", "packets": <expiry>, "bytes": <refresh>}}}`
Счётчик `lease` уже создан в `plan_batch` (`ruleset.rs:158`). Обновление аренды — это `add` существующего объекта. Если nft отвечает ошибкой → `InlineError("nft_failed")` → `deactivate_locked`, т.е. селекторы снимаются. Если nft молча принимает — значение не обновляется, `lease_expiry` всегда читает 0, защита от двух инстансов не работает. Refresh запланирован на момент активации (`lifecycle.rs:169`), так что teardown происходит сразу, Core не уведомляется.
Фикс: `replace` или отдельный объект для аренды; тест на реальном nft.
Вручную: выполнить батч дважды в существующую таблицу, сравнить exit code и `packets` в `nft -j list table`.

### 3. Журнал захвата: карантин сегмента ломает позицию чтения
`crates/hydra-capture/src/spool/writer.rs:691`
`self.refs.retain(|record| u64::from(record.segment) != segment);`
`quarantine_segment` выбрасывает записи сегмента из `refs`, но не сдвигает `head`. Следующий `replay` делает `self.refs[self.head..]` (`:596`): при `head > len` — паника writer-потока (после неё `try_admit` отдаёт `AdmissionQueueFull`, т.е. потеря атрибутируется как «очередь полна», а не как авария); иначе — выборка не с начала и `ack` подтверждает непрочитанное. Карантин срабатывает на EIO/NotFound при чтении сегмента; `is_isolatable` (`:911`) пропускает только `InvalidData`.
Фикс: сдвигать `head` на число удалённых записей с индексом `< head` (или `VecDeque` с виртуальным смещением); паникующий индекс заменить на `get`.

### 4. Журнал захвата: квота навсегда «занята»
`crates/hydra-capture/src/spool/writer.rs:693`
`self.segments.retain(|meta| meta.index != segment);`
Если ошибка чтения случилась на активном сегменте (обычный случай — replay читает только что записанное), его метаданные удаляются. `commit` перестаёт накапливать байты (`:379-383`), `trim_acked` не может ни удалить, ни усечь сегмент → `durable_bytes` не падает, `admit` вечно отвечает `Full` при пустом диске; файл сегмента никогда не освобождается.
Фикс: не удалять мету `current_index`.

---

## Высоко

### 5. Неудачное применение правил снимает старую блокировку и оставляет новую ревизию на диске
`apps/hydra-guard/src/grpc/control.rs:182-197` + `enforcement/inline/lifecycle.rs:113`
`let _teardown = self.deactivate_locked(&mut state);`
`supervisor.apply` уже сохранил новую ревизию (`capture/supervisor.rs:309`), затем `inline.update` **сначала** сносит текущую активацию и только потом проверяет лимиты (`lifecycle.rs:121-150`). При ошибке: capture работает, enforcement отсутствует, в ответе уходит новая ревизия, на диске — новая. Нарушает `SPEC.md:174` «rejected updates retain the previous working state».
Фикс: валидировать и устанавливать новое до снятия старого; при неудаче откатывать ревизию.

### 6. Объявленная политика отказа не применяется в INLINE
`apps/hydra-guard/src/inspection/rules.rs:342`
`on_unavailable: hydra_domain::UnavailablePolicy::Allow,`
Зашито. Ни один путь `enforcement/**` не читает политику сервиса; все fail-пути (`mod.rs:229, 248, 283, 402`) возвращают `Accept`. Оператор ставит `deny` — получает `unavailable_allow`, `parse_failed_allow`, `checker_fail_allow`.

### 7. Неотправленный вердикт теряется
`apps/hydra-guard/src/enforcement/inline/backend.rs:285-305`
`let (queue_num, mut message) = self.pending.remove(position).unwrap();`
Сообщение удаляется из `pending` **до** `queue.verdict(message)`. При ошибке — ретрая нет, пакет остаётся в ядре без вердикта до закрытия сокета (TCP-соединение висит), учитывается только `verdict_errors`. Doc-комментарий (`:117-118`) утверждает обратное.
Фикс: возвращать в `pending` при ошибке, один ретрай, затем политика.

### 8. Полная очередь NFQUEUE: потери не считаются
`enforcement/inline/backend.rs:169`, `:207-216`
`queue.set_fail_open(queue_num, false)`; `kernel_overflow` инкрементируется только при `ENOSPC` от `recv_from`. Ядро при переполнении отбрасывает пакет до userspace; какой errno придёт — не проверено (вероятно `ENOBUFS`). Пакет потерян, счётчик ноль. Понижено до medium: `mod.rs:15-17` объявляет потерю на полной очереди честной, т.е. вопрос в наблюдаемости.
Вручную: `queue_len_default=1`, занять воркер, смотреть `/proc/net/netfilter/nfnetlink_queue` против `queue_overflow` в статусе.

### 9. Ошибка чтения счётчиков ядра неотличима от «данных нет»
`apps/hydra-guard/src/capture/kernel/aya.rs:447-449`
`fn read_counters(&mut self) -> Option<KernelCounters> { self.counters().ok() }`
`counters()` различает четыре ошибки (`:382-425`) — все уничтожаются `.ok()`. `capture_degraded` при `None` ядро не учитывает → `degraded=false`. Doc-comment обещает «Missing map is explicit, never zero».

### 10. Очередь сдачи полна → флаг не сохраняется, запуск Farm падает
`apps/hydra-core/src/modules/flags/repository.rs:58`, `:138`
`anyhow::ensure!(count < 5000, "submission queue full");` … `if auto {enqueue(&tx,&id,&actor,&request)?;}`
`record_captured` ставит `auto = true` безусловно (`mod.rs:219`). `enqueue` — внутри транзакции `insert`, при переполнении откатывается и `INSERT INTO flags`. `host_process.rs:411` пробрасывает `?` → `Scanner::feed` Err → `run()` обрывается на середине → run `failed` (текст ошибки сохраняется в stderr run'а). Пока отправка на паузе и накопилось 5000 pending — каждый запуск, печатающий флаг, падает так. То же через `POST /flags` и `/flags/import`.
Фикс: сохранять флаг всегда, `enqueue` best-effort.

### 11. WebSocket: `selected` с `flow:null` вместо ошибки
`apps/hydra-core/src/modules/traffic/ws/subscribe.rs:122`
`Ok(flow) => out.emit(` … `"flow": flow,`
`Traffic::flow` возвращает `Result<Option<Value>>`; `Ok(None)` попадает в первую ветку. Контракт (`traffic-ws-frame-contract.md:50-52`) прямо запрещает `selected` с `flow:null`. Фронт (`TrafficPage.vue:200-206`) ждёт `flow_unavailable`, выбор зависает в `pendingSelect`.
Фикс: `Ok(None)` → `error_frame("flow_unavailable", true)`.

### 12. Редактор правил молча меняет смысл NOT над направлением
`frontend/src/features/filters/ruleBuilder.ts:122`
`return { ...child, id: crypto.randomUUID(), negate: !child.negate }`
`NOT(c2s ∧ p)` открывается как `c2s ∧ NOT p` и так же сохраняется, без ошибки. Только для одиночного предиката под `not` (для групп семантика сохраняется).

### 13. Новый Python-чекер с совпавшим id перезаписывает чужой
`frontend/src/features/filters/FilterEditorDialog.vue:240`
`id: props.script?.id ?? programIdFromName(name)`
Слаг не проверяется на уникальность; `put_program` (`apps/hydra-proxy/src/request_checks/settings.rs:110`) при совпадении заменяет исходник, сохраняя старые привязки к сервисам. Защита сервисов исполняет чужой код, без ошибки и подтверждения.

---

## Средне

### Core
- **`flags/mod.rs:181`, `:204`** — `&& m.len() <= 256` — совпадения длиннее 256 байт молча отбрасываются, хотя `flag_pattern` допускает 4096; `import_text` при этом падает целиком на «invalid flag length».
- **`infrastructure/db/mod.rs:99`** — `.map_err(|_| anyhow::anyhow!("database busy"))?` — пул writer'а — 32 permit'а `try_acquire`; любая транзиентная перегрузка → `run()` Err → run `failed`, дочерний процесс убивается по `kill_on_drop`. Дефект «ошибка логирования = провал запуска» реален; лёгкость срабатывания завышена (нужно 32 конкурентные операции).
- **`auth/mod.rs:173`** — `anyhow::ensure!(attempts.1 < 20, "login rate limit");` — счётчик один на процесс, растёт и на успешные входы; 20 попыток любого клиента → все легитимные входы получают `401 Authentication failed`, лимит неотличим от неверного пароля. Для несуществующего пользователя Argon2 не считается — timing-оракул.
- **`host_packages.rs:123,128`** — `read_to_end(&mut out_pipe, &mut stdout)` — вывод pip читается в память без лимита (в `submitter_process.rs` есть `OUTPUT_LIMIT`, здесь нет).
- **`flags/script_http.rs:13-19`** — любой `anyhow` → `400` + `value.to_string()`; конфликт ревизии сабмиттера и `database busy` уходят как 400 с внутренним текстом. (В `farm/http.rs` часть конфликтов даёт 409 — только для `delete.rs`.)
- **`farm/runtimes/chunks.rs:128`** — `DELETE FROM farm_runs WHERE id IN (...)` — при превышении бюджета чанков целиком удаляются старейшие завершённые run'ы, без аудита и лога (в `prune_runs` аудит есть).
- **`flags/mod.rs:117`** — `.map(|s| s.validate())` с `?` в `Flags::open` — невалидный сохранённый конфиг сабмиттера (после смены версии regex-крейта) → Core не стартует; починить из UI нельзя. Редко, понижено до low.

### Core — Traffic
- **`favorites.rs:31`** — `let _guard = FAVORITE_MUTATION.lock().await;` — глобальный мьютекс держится через до 128 последовательных RPC к Proxy по 3 с; `favorite_impl` (`:149`) ждёт его без таймаута → `PUT .../favorite` висит. «6 минут» достижимо только при живом, но медленном Proxy; при недоступном — `break`. Понижено до medium.
- **`favorites.rs:52`** — `let Ok(reply) = result else { continue; };` — отвергаемое намерение (NotFound/ResourceExhausted) навсегда остаётся `pending` и повторяется каждые 2 с под тем же мьютексом; в аудит не пишется.
- **`mirroring/service.rs:693`, `repository.rs:835`** — `u64::try_from(crate::modules::auth::now())` — `auth::now()` возвращает секунды, функция называется `now_ms` и пишет в `created_at_ms/at_ms`. Все метки mirroring в API в 1000 раз меньше.
- **`retention.rs:148`** — `DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2 AND kind='capture_terminal'` — при подрезке одного сообщения удаляются lifecycle-маркеры **всех** сообщений потока; у живых строк остаётся висячий `terminal_event_id`. Строки выше (`:141-147`) уже делают правильное удаление по `event_id`.
- **`retention.rs:189`** — `params![service, remaining, used]` в `updated_ms` пишутся байты. Low: колонку никто не читает.

### Guard
- **`enforcement/inline/mod.rs:304`** — `let deny = snapshot.packet_incomplete_fallback(&context);` — `packet_applicable` возвращает `false` для `Python`, поэтому `on_incomplete = Deny` python-правила игнорируется: GSO-сегмент или пакет > `copy_range_bytes` (4096) пропускается, вопреки `mod.rs:13-14`.
- **`enforcement/inline/mod.rs:388-408`** — первый `PythonOutcome::Unknown` терминален → `Accept`. Правило A (priority 100, `on_error=allow`, программа не выложена) затеняет правило B (priority 50, блокировка по флагу): B не выполняется никогда.
- **`flows/table.rs:881-885`, `:1181`** — `d.next_seq = seq.wrapping_add(payload_len); return (events, delta);` — ретрансмиссия с полностью дублирующим захваченным префиксом продвигает курсор через незафиксированные байты без `note_gap`; следующий сегмент пишется в `StreamWindow` встык (`:268-275`) — окно склеивает несмежные участки, regex по `stream_window` может совпасть на склейке.
- **`flows/table.rs:703-710`** — `tombstone_order.push_back(key.clone())` — очередь хранит дубликаты ключей; после 1025 закрытий одного tuple `pop_front` удаляет актуальный tombstone → generation 0 → `flow_id`/`message_id` повторяются. Нарушает `SPEC.md` §15 «an expired sample never resolves to unrelated bytes».
- **`inspection/rules.rs:101-109`** — проверяется только равенство ревизии: снапшот с **меньшей** ревизией компилируется и публикуется (`applied: true`); иной набор с той же ревизией принимается как idempotent без компиляции. В mirror-пути `Stale` есть.
- **`lifecycle.rs:286-292`, `:177-186`** — `deactivate_locked` не очищает `state.engine`, `state.active` пишется и нигде не читается → `GuardStatus.inline_counters` отдаёт счётчики мёртвой активации, `supported_inspection_modes` рекламирует INLINE по флагу сборки.
- **`lifecycle.rs:236-239` → `backend.rs:252-257`** — после `remove_all` воркер продолжает `recv()`, а `recv` лениво делает `bind_one` — процесс держит привязанные NFQUEUE-сокеты без правил; чужая попытка занять те же номера → `queue_bind_failed`.
- **`writer.rs:335`** — `resolved_through` обновляется до `save_state` и не входит в `rollback` → после сбоя state на рестарте `recovery.rs` фабрикует ложную потерю `spool_tail_truncated`, ставит `degraded` и безвозвратно пропускает диапазон seq.
- **`lifecycle.rs:234-239`** — мьютекс жизненного цикла держится на всю оценку пакета, включая синхронные python-чекеры (до `rules × deadline`); `update` из async-хендлера (`control.rs:182`) и `counters()` блокируются на секунды.
- **`supervisor.rs:55-59`** — `timeout(5s, join).await.is_err()` → по таймауту `JoinHandle` уничтожается без `abort`, задача отсоединяется и продолжает дренить старый ring, а `teardown_locked` уже подменил backend. Low: цикл прерывается на `shutdown.cancelled()` между батчами.

### Крейты, Proxy, фронтенд
- **`liveSocket.ts:401`** — `if (frame.type === 'ready') { onReady(); …` — повторный `ready` приходит на **каждый** in-band `auth` (клиент шлёт его каждые 45 с, `subscribe.rs:66-76`), и `onReady` переотправляет `subscribe/select/pause`, а `TrafficPage.vue:213` на `snapshot` делает `rows.value = mergeFlows([], …)` — загруженные страницы списка сбрасываются каждые 45 с. Поднято до medium.
- **`liveSocket.ts:304`** — `if (!socket || socket.readyState !== WebSocket.OPEN) return` — `messages()` при не-OPEN выбрасывается; после реконнекта `onReady` переотправляет `select`, но не `messages` → пустая панель расшифрованных сообщений при статусе `ready`. «Вечный loading» не подтвердился.
- **`request_checks/mod.rs:214`** — `if service.forwarding.is_some() {` — комбинация «чекер + forwarding» валидна в API, но каждый запрос закрывается, а статус показывает «ошибки чекера», не конфликт конфигурации. (Proxy — сохранённый код.)

---

## Низко (подтверждено)

- `farm/service.rs:288` — артефакт создаётся `create_new` до `INSERT`; сбой `INSERT`/`COMMIT` оставляет файл, повторная загрузка того же содержимого — `EEXIST` навсегда. `to_string_lossy()` для пути.
- `host_packages.rs:65` — ожидание `INSTALL_LOCK` не учитывает deadline → «pip install timed out» без начатой установки; общее дерево `pylibs` у Farm и сабмиттера.
- `farm/scheduler.rs:124` — `.is_ok()` глотает ошибку тика; `next_run` не сдвигается → неудачный enqueue повторяется каждую секунду вечно, без лога. Любое сохранение эксплойта сбрасывает `next_run`.
- `api/static_files.rs:28-38` — нет `Content-Security-Policy` / `frame-ancestors`; консоль можно вложить в iframe.
- `flags/script_config.rs:293` — аудит на каждый `GET /submitter` (поллинг 3 с → ~29k записей аудита в сутки на вкладку) в write-транзакции.
- `ws/session.rs:120` — событие без `occurred_ms` проходит фильтры `since_ms/until_ms` (сейчас все события Core несут поле — задел).
- `favorites.rs:158` — `SELECT count(*) FROM traffic_favorites` считает и `'removing'` → ложный `409 favorite_capacity_exhausted` при 127 сохранённых.
- `repository.rs:434` — `SERVICE_BYTES + MAX_BATCH_BYTES` (256 КиБ) меньше реальной границы батча (512 КиБ) и не связана с конфигом; шторма `quota_exhausted` не будет.
- `mirroring/http.rs:113` — 12 мутаций mirroring без проверки `Origin`, тогда как `traffic/diagnostics.rs:60-70` её требует. Defense-in-depth.
- `ws/mod.rs:168` — `poll_history` с `timeout(1500ms)` внутри основного `select!`: на время опроса не читаются `Incoming`/`Auth`.
- `aya.rs` `publish` — map `CONFIG` никогда не пишется; `capture_len()` в ядре всегда 512 (`preview_bytes` не работает, данные не теряются).
- `ebpf/.../capture.rs:110-112` — `COUNTER_SCOPE_MISS` инкрементируется для любого пакета вне scope (посторонний трафик на интерфейсе), а `indicates_loss()` считает `scope_miss > 0` потерей → после первого apply Guard навсегда `degraded`. (Механизм из отчёта волны 1 — «окно между записями maps» — опровергнут: `publish` идёт при снятых линках.)
- `engine.rs:316` — бюджет `global_queue_bytes` не учитывает `in_flight_bytes` (перебор ≤ 8 × 64 КиБ).
- `engine.rs:830-831` — `pop_next` обходит `BTreeMap` с наименьшего ключа: первая непустая политика голодит остальные (потери считаются).
- `sink/archive.rs:432-434` — при ошибке записи кадра файл вне `state.files` → никогда не удалится, вне учёта; sink сразу poisoned, рост ограничен одним файлом.
- `sink/archive.rs:254-257` — первая ошибка навсегда отключает архивное зеркало до повторного apply (у коллектора есть backoff).
- `clock.rs:33` — `.unwrap_or(0)` при ошибке `SystemTime` ломает возрастной retention архива.
- `inspection/python.rs:125-130`, `supervisor.rs:113-118` — state-каталог чекера не проверяется на uid/mode/symlink; скрипт — `is_file()` с следованием симлинка; bind без `O_NOFOLLOW`. `program_root` валидируется как приватный, поэтому нужна уже скомпрометированная папка.
- `ruleset.rs:376-388` — «таблицы нет» распознаётся по английскому тексту stderr nft.
- `enforcement/inline/mod.rs:226` — `payload_budget_bytes` (≥64 КиБ) сравнивается с `skb.len()` (≤65535) → `admission_full` недостижим.
- `filter-engine/rate.rs:17-23`, `lib.rs:348-353` — при исчерпании кардинальности (1024 ключа) `exceeds` → `None` → `unwrap_or(true)` → `on_exceed` для всех новых ключей.
- `inline/queue.rs:117-119` — `&skb[header_len..]` не обрезается по IP total length; padding skb попадает в `raw.bytes`.
- `request-checkers/supervisor.rs:291` — все ошибки IPC → `WorkerExited` (диагностика).
- `flows/table.rs:489-490` — пакет после FIN/RST отбрасывается без `Dropped`-события и счётчика.
- `grpc/diagnostics.rs:105` — `get_flow_history` без `check_provenance` (хендлер — стаб, всегда `not_found`).
- `hydra-wire/rules.rs:55` — асимметрия кодов `on_exceed` (прямой — любые, обратный — 3/4/5). Недостижимо: `CompiledSnapshot::compile` (`filter-engine/lib.rs:151-157`) отвергает до сохранения.
- `wasm.rs:208` — `512 * 1024` потолок сериализованного входа меньше `MAX_INPUT*4 + MAX_STATE*4` (JSON-массив чисел) — декодер с state на лимите получает `failed=true` навсегда.
- `hydra-rewrite/framing.rs:86` — запас 16 КиБ рассчитан ровно на 8 КиБ-буфер чтения (`bridge.rs:219`); смена буфера → отказ легитимных кадров.
- `hydra-domain/rules.rs:11` — `Double(f64)` идёт JSON-числом, non-finite → `null` и не читается обратно (через REST NaN не проходит).
- `ruleBuilder.ts:105` — правило с `{"type":"double","value":1.5}` открывается, но не сохраняется («whole number of bytes»).
- `forwarding/store.rs:191` — мьютекс журнала подмен держится через `sync_data`, общий для всех namespace — каждое новое сопоставление сериализует все forwarding-соединения.
- `http.rs:32` — при ошибке `feed()` буфер восстанавливается целиком, включая уже отданные кадры (зафиксировано тестом `decoders.rs:205-206`); влияет только на пассивные потребители.
- `body_size.rs:219` — `b"\r\n"[position as usize]` без проверки `position < 2` (инвариант держится).

---

## Опровергнуто (не чинить)

- `ebpf/capture.rs:78` «окно count=0 между записями maps» — `publish` идёт при снятых TCX-линках (`manager.rs:121-125`), пакетов в программе нет. Симптом «навсегда degraded» реален по другой причине (см. низко).
- `hydra-domain/rules.rs:51-56` «пустая группа `all` блокирует всё» — `expression.rs:39-40` отвергает `empty expression group` при компиляции, до оценщика не доходит.
- `forwarding/bridge.rs:225` «хвост на EOF молча отбрасывается» — внутренний цикл (`:270`) повторяет `feed(&[], eof=true)`, пока `pending()` → `bail!` и `store.errors` растёт.
- `scriptFilters.ts:37-44` «applied до подтверждения в UI чекеров» — `policies.value` присваивается из свежего GET, локально результат не применяется.
- `backend.rs:288-291` «коллизия packet_id между очередями» — `pending` не накапливается: `recv` отдаёт один пакет, `submit` вызывается до следующего `recv`.
- `boundary.rs:1150` «вызывающий крутится на одном хвосте» — `consumed` доходит до `min(FEED_MAX_BYTES, len)`, остаток только при `len > 262144` и покрыт тестом.

---

## Что доработать (обоснованное, по убыванию пользы)

**Надёжность и восстановление**
1. `catch_unwind`-очерченный цикл writer-потока spool с явным `poisoned`-статусом; паника writer'а сегодня выглядит как «очередь полна».
2. Тест на `quarantine_segment` (сдвиг `head` и карантин активного сегмента) — существующий покрывает только `unlink_failed`.
3. `InlineConfig` должен нести `on_unavailable`/`on_error`, а `GuardStatus` — показывать политику и её следствие.
4. Тест «rejected update не ломает предыдущую активацию» — сейчас `g_lifecycle_refuses_more_than_one_inline_scope` проходит только потому, что предыдущей активации нет.
5. Аренду INLINE — на объект с обновляемым значением; тесты refresh / steal-after-TTL / nft недоступен.
6. Тесты на полную очередь, смерть воркера, смерть Guard, «no listener» — ровно то, что требует `guard-content-filtering-audit.md` §5.
7. В `Flag insert` — разделять `QueueFull` и не рвать поток сканера.
8. Для записи логов Farm — ожидающий `acquire()` вместо `try_acquire`; ошибка логирования не должна менять статус run.
9. `Flags::open` — деградировать при невалидном конфиге сабмиттера (`config=None`, аудит), а не отказывать в запуске.
10. `retention.rs:148` — удалять маркер по `event_id` (см. средне).
11. `recovery.rs` — `resolved_through` в `pre`-кортеж и `rollback`.
12. Политика «encoder dedupe»/`clock` — возвращать `Option<u64>` вместо подстановки нуля.

**Наблюдаемость**
13. Поле «counters unavailable» в `KernelStatus`/`GuardStatus`.
14. Generation-слот в `CONFIG`/`COUNTERS`, чтобы различать потери «до» и «после» apply; не считать `scope_miss` от постороннего трафика потерей.
15. Писать `CONFIG` map при apply (или убрать слот из контракта).
16. `deactivate_locked` — очищать `state.engine`; `supported_inspection_modes` — из живой активации; `active`/`bound` — из реального состояния.
17. Явные счётчики квот (флаги/наблюдения/запуски) и «деградированное» состояние Farm/сабмиттера в UI.
18. Аудит удаления run'ов в `chunks.rs::rotate_to`.
19. Отдельный `429/rate_limited` в auth; лимит по username+источнику; фиктивный Argon2 для неизвестного пользователя.
20. `manager.rs:82` — не перетирать `cleanup_verified` от backend'а (латентно).
21. Пул python-чекеров: бюджет спавнов на интервал, метрика «killed workers»; `check` помечен как round-robin, но всегда начинает с worker 0.

**Правила**
22. `rules.rs:101-109` — отвергать `revision <= applied` кодом `stale_revision`, как в `grpc/mirror.rs`.
23. `packet_incomplete_fallback` — учитывать python-правила по их `on_incomplete`.
24. `decide_python` — `Unknown` запоминать и продолжать; терминальный — первый `Match`.
25. `flow table` — при `skip`-ветке ретрансмиссии звать `note_gap()` и разрывать окно.
26. Tombstone — счётчик ссылок на ключ или проверка уникальности в очереди.
27. `manager.rs:121` снимает TCX-линк до применения нового scope — окно без наблюдения не маркируется как gap.
28. `filter-engine/rate.rs` — на исчерпании кардинальности считать «не превышено» с явным `state_exhausted`.
29. `queue_start`/`reply_queue_num` — проверять занятость до `apply_plan`.

**Core, API, фронтенд**
30. `ensure_private_root` (`archive.rs`) делает `set_mode(root, 0o700)` на существующем каталоге — права меняются молча.
31. `MirrorEngine::apply` строит sink'и (файлы, chmod) до проверки revision.
32. `MirrorEngine::status()` держит engine-мутекс и зовёт `sink.health()` — сериализует `try_enqueue` на packet path.
33. Fuzz/мутационные тесты на `format::decode_record` и `MirrorRecord::decode` (работают на недоверенных байтах после краша).
34. `capture_body.rs` — аудит до Proxy-вызова (сейчас 503 при уже прочитанных байтах).
35. Не аудируются отклонённые попытки поиска (`search_busy`, `invalid_frame`) при контракте «Every search attempt/result is audited».
36. `probe_trace` — `VecDeque` вместо `Vec::remove(0)` (микро).
37. `loss-леджер` — `as i64` без saturate (`repository.rs:2166-2179`).
38. `flag_pattern` — валидация в `Service::validate`, а не только при `Store::configure`.
39. Проверять уникальность `programIdFromName` до отправки и/или отвергать чужой `id` в `put_program`.
40. Отвергать «чекер + forwarding» при сохранении настроек, а не на пути каждого запроса.
41. Клиентский таймаут на `messages`/`search` и повтор после `onReady`; дедуплицировать `ready`.
42. Согласовать `MAX_STATE`/`MAX_INPUT` с бюджетом сериализованного входа в `wasm.rs`.
43. Fuzz/property-тесты на `HttpDecoder`/`http_response` и `Frame::rewrite` (инвариант «без совпадений — байты идентичны»).

---

## Проверить вручную (нельзя доказать чтением)

1. nft `add counter` для существующего именованного counter — exit code, меняются ли `packets`/`bytes` (находка 2).
2. Полная NFQUEUE — что в `/proc/net/netfilter/nfnetlink_queue` против `queue_overflow` в статусе; какой errno от `recv` (находка 8).
3. Паника writer'а spool — сегмент → `ack` внутрь → сделать файл нечитаемым → `replay` (находки 3, 4).
4. `scope_miss` на интерфейсе с посторонним трафиком → `GuardStatus.loss.kernel_scope_miss` растёт ли.
5. `Handle::block_on` из `spawn_blocking` на tokio 1.53.3 — панирует ли (находка «python.rs:188» понижена до low; производственный вызов нарушает doc-контракт).
6. Нагрузка на `try_acquire` (32 permit'а) — набираются ли 32 конкурентные операции (есть `Database::exhaust_for_test`).
7. Повторный `ready` каждые 45 с — прокрутить список на 2–3 страницы, ждать 45 с, посмотреть сброс.
8. Реконнект во время выбора сессии — пустая ли панель сообщений при статусе `ready`.
9. `traffic_quota_state.updated_ms` при `protected_rows` — байты ли там.
10. `truncate` одного сообщения у потока с 3 маркерами — каскад в реальном SQLite.

---

## Покрытие

| Участок | Прочитано полностью | Не читалось |
|---|---|---|
| Core: farm, flags, infrastructure, api, auth | host_process, submitter_process, host_packages, db/mod, crypto, operations, maintenance, farm/service, scheduler, completion, delete, retention, process_results, flags/*, auth/*, api/*, app.rs | effectiveness_repository, read_pool, compression, capture_session, lib.rs, main.rs; proxy_client/guard_client — только grep |
| Core: traffic, mirroring | все не-тестовые файлы (repository.rs целиком 2600 строк) | SPEC §7 полностью, migrations 0032/0034 |
| Guard: capture, mirroring, eBPF | ebpf/**, hydra-capture/**, capture/kernel, kernel/aya, task, supervisor, mirroring/*, sink/* | host-tests, docs/guard-*implementation.md, CRITICAL_SPOOL.md |
| Guard: enforcement, flows, rules, gRPC | enforcement/inline/*, manager, flows/table (1220), inspection/*, grpc/*, filter-engine, request-checkers, ebpf-common | telemetry/**, state/**, history, config/** целиком |
| Крейты, Proxy, фронтенд | protocol-runtime/**, rewrite, wire, domain (rules, decimal, protocols, forwarding), compression, sdk; forwarding/*, request_checks/*, body_size, protection; auth/*, router, liveSocket, scriptFilters, ruleBuilder | proxy transport/{udp,tls}, app, config, state, security, inspection/capture, history, grpc, telemetry; остальной фронтенд |

Стилевых замечаний нет; всё, что выше, — поведение кода.
