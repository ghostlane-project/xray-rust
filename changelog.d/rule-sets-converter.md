- A new crate, `ghostlane-sets`, turns the rule sets of a Clash list
  (`rule-providers`: yaml, text and mrs; domain, ipcidr and classical) into
  entries of one `.dat` file that the engine reads. Lines a `.dat` cannot hold
  are given back. The files are a stranger's: what they claim allocates nothing
  and each set has a bound.
- ABI 1.23: `xray_sets_convert` makes one geodata file of the sets a request
  names by their paths, with a report of what became of each;
  `ghostlane-engine convert-sets` is the same for a host with the program.
