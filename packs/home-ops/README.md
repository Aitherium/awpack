# `home-ops` — Aither HomeOS Ambient OS, Home & Media Pack

Make your operating system disappear — safely.

## What Ships Inside
- **Live Self-Extending Taskbar Widgets (`widget_add`, `widget_list`, `widget_remove`, `widget_undo`)**: Declarative JSON widgets rendered live in `<1s` on both Linux `awnix` Waybar and Windows Desk Overlay (`~/.config/aitheros/widgets.json`), with automatic undo snapshots and zero arbitrary shell execution.
- **Home Assistant Sensors & Automations (`ha_entity_state`, `ha_trigger_action`)**: Read solar watts, shower energy, doorbells, and cameras; drive WLED/Hue lights and scenes; enforce a fail-closed Decision Card gate before touching security-sensitive domains (`lock`, `alarm_control_panel`, `cover`, `siren`).
- **Local Media Hygiene & Taste-Grounded Picks (`media_organize_library`, `media_recommend`)**: Audit video libraries for missing `.srt` subtitles and naming drift (dry-run by default), and recommend shows/movies using your sovereign local taste profile.
- **Quiet Personal Life Memory (`life_remember_preference`, `life_recall_profile`)**: Store preferences across media, travel, home routines, and hardware in `0600` local sovereign storage (`~/.aither/life_profile.json`) so Aither never makes you repeat yourself.
