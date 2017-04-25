After reviewing Veramine's detection gaps in the [[Mitre ATT&CK matrix|https://attack.mitre.org]] matrix, we decided to research the feasibility of adding stronger detection of rogue rundll32.exe processes.   

The first step was to login to the Veramine portal for a customer with a few hundred hosts installed.  This customer has graciously [[given us permission|verify]] to "hunt" in their data.  We start by searching for all processes where the process binary was named rundll32.exe.

[[images/rundll-1.png]]

[[images/rundll-2.png]]

24,047 processes is too many to review by hand even for a very dedicated analyst.  However, its clear from paging through a few hundred search results that many processes have the same command line.  So the next step is to review one process for each unique command line and decide if that particular command line is safe enough to ignore.  One criteria to use for this kind of trust decision is whether all loaded images are either Microsoft-signed DLL or binaries signed by a trusted publisher.  The first few processes loaded only Microsoft-signed binaries so we began filtering out unique command lines using the search GUI:

[[images/rundll-3.png]]

This eliminated significant numbers of processes very quickly.  The first excluded command line dropped the search results from 24047 down to 23020.  The next filtered command line dropped total matches to 20863.  And then down to 19923, then 17121, and so on.  After reviewing and filtering out just 18 unique command lines, the total match count was below 10,000.  After reviewing 45 unique processes, the number of matches was down to a manageable 1831:

[[images/rundll-4.png]]

At this point there were fewer instances of 

[[imagesrundll-5.png]]

Early in the search, this eliminated lots of processes very quickly.  From 24,047 down to 