"""Phone storage: collect app files from a rooted phone over adb, read them and link them to a RAM run.

The method (a root tar of /data over adb, a list of app databases and
settings files to take out, SQLite and XML readers, WebKit time conversion)
follows Kai's reiko_acquisition (https://github.com/Kaito-Yuzus/reiko_acquisition),
used here with permission (his repository has no licence file). What to collect is held in
``data/phone_profile.json`` and how phone records link to RAM findings in
``data/phone_links.json``, so new apps can be added without changing code.
"""
