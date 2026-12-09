# `.APP` file format -- [WIP]

> **Status: WORK IN PROGRESS -- not a spec.** Notes and open questions only.
> Nothing in this file is decided; do not build against it.
> These are verbose AI-written notes and have not been proofread, unlike the
> final-ish documents.

`.APP` files live in `SD/PRIVATE/PRISM/APPS/` with uppercase 8.3 names
(`2_prismloader_files.md`). An app is a launchable program with its own UI
that is opened and closed, as opposed to a `.MOD`, which is a persistent
ON/OFF change to the stock camera.

## Option to explore: one folder per app

Not decided. The same shape as the folder-per-mod option in
`4_dotmod_format.md`: each app is a folder named by its ID, with the code
under a fixed name and its resources next to it.

```
SD/PRIVATE/PRISM/APPS/
  <ID>/                # 8.3 folder name = app ID
    MAIN.APP           # the code (fixed name)
    MAIN.MD5           # its expected MD5 digest
    ...                # resources, at most one subfolder level
DATA/CONF/<ID>/        # the app's own configuration
```

The same rules apply as for mods: the 60-character path budget suggests at
most one subfolder level (`/PRIVATE/PRISM/APPS/<ID>/` is also 29 characters), the human-readable name lives in metadata rather than the
folder name, resources are best covered by a manifest in `MAIN.APP`, and
`APPS/<ID>/` stays read-only to the camera. Apps are likely to carry more
resources than mods (graphics, fonts), so the folder matters more here.

## Open questions

- What is an `.APP` file: a plain ARM ELF that prismloader runs, a `.MOD`
  variant, or an archive (code + assets)?
- How is an app launched and closed (menu row, button)?
- How does it get the display and input while it runs, and how does the
  stock UI get them back afterwards?
- Does an app run as its own process, or inside the UI process like a mod?
- Where does an app keep its settings -- `DATA/CONF/`, or its own folder?
- What may an app do that a mod may not, and the other way round?
