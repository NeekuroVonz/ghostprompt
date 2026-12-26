// Stand-in for @tauri-apps/api while the interface is recorded.
type State = { snapshot: unknown; record: unknown; apps?: unknown[] };
const w = window as unknown as { state: State; show: (s: State) => void };
let changed = () => {};
w.show = (s) => {
  w.state = s;
  changed();
};
export const invoke = async (command: string): Promise<unknown> => ({ get_state: w.state.snapshot, ai_apps: w.state.apps ?? [] })[command] ?? w.state.record;
export const listen = async (_: string, f: () => void) => {
  changed = f;
  return () => {};
};
