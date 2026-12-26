"""The program looks after itself (ADR 0025): repairs by rule, tuned settings, the upkeep review and the journal.

- ``journal``: ``upkeep_actions`` (migration 56), what the program did and how to undo it.
- ``repairs``: the closed registry of the repairs a rule may make by itself, their detections and their limits.
- ``checker``: the Engine's hourly check, which only detects and queues one ``upkeep`` job when something waits.
- ``undo``: the dispatch from an action's ``undo.operation`` to the function that reverses it.
- ``report``: the one document the Upkeep screen, ``GET /api/v1/upkeep`` and ``agimaestro upkeep`` answer.
"""
