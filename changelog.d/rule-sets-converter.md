- A new crate, `ghostlane-sets`, turns the rule sets of a Clash list
  (`rule-providers`: yaml, text and mrs; domain, ipcidr and classical) into
  entries of one `.dat` file that the engine reads. Lines a `.dat` cannot hold
  are given back. The files are a stranger's: what they claim allocates nothing
  and each set has a bound.
