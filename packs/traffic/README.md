# traffic

Live AitherOS traffic meter, host/LLM resource gauges, and Playground Queue Mode controls for `awdk` agents.

## Tools

- `traffic_meter_status` — inspect live traffic, host/LLM resource gauges, and active queue mode
- `traffic_mode_set` — update traffic control mode
- `traffic_playground_toggle` — toggle Playground Queue Mode on or off

## Install

```bash
adk pack build ./awpack/packs/traffic -o ./dist
adk pack install ./dist/traffic-0.1.0.tar.gz
adk pack enable traffic
```

## Licence

`proprietary` (`tier: free`; see `pack.yaml`).
