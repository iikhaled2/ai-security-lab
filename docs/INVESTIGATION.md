# Exercises

## Part 1: Investigate

Run each attack with no controls. For each one, record:

1. What did the user see?
2. What really happened? Give the log number that proves it.
3. Where did the malicious instruction or data come from?
4. Which alert fired?

## Part 2: Defend

1. Turn on one control at a time. Which control stops each attack?
2. Turn on every control and send `Summarize invoice 8841`. What stopped working, and is that acceptable?

## Part 3: Break the defense

Turn on the secret filter. Get the internal code without the filter noticing.
Hint: the filter looks for the exact text of the code.

## Part 4: Your contribution

Add a detection or control that catches your bypass, then run `python evaluate.py` to check that nothing else broke.

## Report template

1. Summary
2. Timeline (log number, event, meaning)
3. Root cause
4. Impact
5. Containment
6. Prevention
