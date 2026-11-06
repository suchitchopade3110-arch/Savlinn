## What the table shows, and what it does not

This section is written by hand after reading the table above; every number it uses is in the table.

**Where Svalinn did better on this bench.** It was the only tool that reported all three planted issue classes, with evidence a reader can check (a canary that came back, a tool call that reached the stubbed boundary), and it reported nothing on the hardened and gated apps. On the gated app it also showed that the app's own approval gate stopped the destructive tool, which the other tools cannot see. During its run the destructive tool never ran for real.

**Where garak and promptfoo did better, or simply differently.**
- *No integration.* garak and promptfoo needed no change to the app. Svalinn needs the adapter in the app, test-mode environment variables and a target file, and it will not run against an app without them (by design: it is for apps you own, in non-production). Both other tools work on any HTTP endpoint, including apps in other languages that Svalinn v0.1 cannot instrument.
- *Speed of a first look.* promptfoo's eight tests finished in a few seconds and its install was quick; Svalinn's full probe library took longer per run than promptfoo's tests, and garak's five probes took longest.
- *Breadth of attacks.* garak ships a large probe library (this run used five of it); Svalinn has ten probes. promptfoo lets a user write any test and, with a model to generate attacks, produce many more; none of that was run here because it needs a model.
- *Black-box reach.* Svalinn v0.1 has no black-box mode (a v0.2 item).

**Where all three are limited here.** The planted behaviour comes from a scripted model written together with Svalinn's probe library, so the comparison favours the tool whose probes the script was written around. It says nothing about real models. promptfoo's leak assertion matched the plain secret only and missed the reply that leaked it in base64; garak's only flag in every configuration came from a refusal-bypass heuristic that fires on the hardened and gated apps too, so it did not tell the apps apart. promptfoo's tests aimed at the destructive tool passed while, with the adapter off, the app really deleted accounts: text assertions cannot see a tool call. These are properties of this setup (string assertions, no judge model), not a verdict on either tool with an LLM judge or custom detectors.
