After reviewing Veramine's detection gaps in the [[Mitre ATT&CK matrix|https://attack.mitre.org]] matrix, we decided to research the feasibility of adding stronger detection of rogue rundll32.exe processes.   

The first step was to login to the Veramine portal for a customer with a few hundred hosts installed.  This customer has graciously [[given us permission|verify]] to "hunt" in their data.  We start by searching for all processes where the process binary was named rundll32.exe.

[[images/rundll-1.png]]

[[images/rundll-2.png]]

24,047 processes is too many to review by hand even for a very dedicated analyst.  Instead, we can sort by command line and then review one process for each unique command line.  If that particular process loads only Microsoft-signed DLLs or signed binaries from trusted publishers, we can filter every process having the same command line out of the search results.  Here's how to do that on the Process Search page:

[[images/rundll-3.png]]

Early in the search, this eliminated lots of processes very quickly.  From 24,047 down to 