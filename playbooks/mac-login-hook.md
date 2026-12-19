# Login and logout hooks

Advice: Almost nothing legitimate uses a login hook today, so read the program it runs before you do anything else.

**What it means.** A login hook is a program macOS runs at every login, and a logout hook runs at every logout. Apple retired the feature years ago and it still works. The check reads the hook settings for your account and for the whole Mac. A hook kept in the root account's own settings can only be read with admin rights, so it is out of reach here.

**Innocent causes.** An old management tool from work or school set one. You set one yourself long ago.

**Check it in two minutes.** The evidence shows the program path, who signed it and when it arrived. Open the script in a text editor and read what it does.

**If it is real.** Remove it with `sudo defaults delete com.apple.loginwindow LoginHook`, or `LogoutHook` for a logout hook, and move the script aside. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>` keeps it listed and stops the alerts.
