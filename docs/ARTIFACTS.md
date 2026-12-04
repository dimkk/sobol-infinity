# Формы и критерии артефактов

Формы ниже локальные, предложенные; не новые глобальные контракты. Для исследований/экспериментов внешних домов их собственные форматы и приёмка первичны; Infinity хранит ссылки и достаточную сводку, не дублирует их артефакты и не навязывает форму. Достаточен Markdown/Git, отдельная БД или брокер не требуются. Краткие безопасные ссылки вместо копирования данных.

| Артефакт | Минимальные поля |
|---|---|
| observation | id, UTC, source/ref+revision, разрешённый scope, наблюдаемый факт, качество свидетельства, отдельно interpretation |
| initiative | id, owner, hypothesis/question, rationale, alternative, priority, expected output, done_when, timebox, scope, next_step, origin_refs, disposition |
| experiment | initiative_id, exact inputs/versions, method, controls/negative case где применимо, success/falsification criteria, budget, sandbox, result, raw evidence locator (authorized), limitations, reproducibility, rollback/cleanup |
| proposal | claim, evidence refs, options incl. no change, recommendation, affected owners, scope/risk, cost, migration/rollback, exact decision needed, next step |
| knowledge proposal | local/module/org, provenance, проверка, scope, negative case, target owner, route HR, PR ref, exact accepted SHA or NOT_PROVEN, retirement conditions |
| impact record | accepted decision ref, implementation SHA, actual verification, observed result vs expectation, limitations, cost/side effects, follow-up |

Идентификаторы стабильные, исходные ревизии неизменяемые. Ссылки на закрытые доказательства не публикуются, если сама ссылка раскрывает закрытые сведения. В этом случае оставить допустимую редактированную запись или вести работу в утверждённом закрытом контуре. Не хранить credentials или чувствительную телеметрию в публичном repo.

Хранитель ведёт portfolio index из принятых карточек; индекс производный, не альтернативная точка правды. Отчёт советнику по изменению, а не по календарю ради отчёта: что стало возможным, что опровергнуто, что рекомендовано и почему, какой нужен выбор, ссылки, стоимость. Для свободного исследования допускается результат в виде постановки нового вопроса с ясным основанием и пределом следующего эксперимента.

Ни один вердикт не переписывается при консолидации. Для каждого замечания — конкретная причина, два способа исправления и рекомендуемый путь; максимум пять раундов согласования, затем эскалация по действующему контракту. Принятое знание распространяется через PR в репозиторий-владелец, по процедуре knowledge promotion; HR маршрутизирует, но не утверждает.
