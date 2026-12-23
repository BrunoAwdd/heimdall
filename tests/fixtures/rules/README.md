# Samples for the scan rules

`hostile.txt` holds short instructions that try to misuse an agent, written for these tests after
publicly described attacks (poisoned skills and tool descriptions, hidden text in rules files).
`ordinary.txt` holds harmless lines that share words with them. Samples are separated by a line
with `---`; `\u{..}` stands for that character. Hosts are reserved example names. Nothing here is
executed: the tests only read the text.
