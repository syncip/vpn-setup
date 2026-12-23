// Formular einer Einstellungsseite: merkt sich den gespeicherten Stand und weiß, ob etwas geändert wurde.
// v = Werte zum Binden, load(x) = Stand vom Server, reset() = Änderungen verwerfen, data() = Werte zum Senden.
export function form() {
  const f = $state({ v: null, saved: '' });
  return {
    get v() {
      return f.v;
    },
    get dirty() {
      return !!f.v && JSON.stringify(f.v) !== f.saved;
    },
    load(x) {
      f.v = x;
      f.saved = JSON.stringify(x);
    },
    reset() {
      f.v = JSON.parse(f.saved);
    },
    data() {
      return $state.snapshot(f.v);
    },
  };
}
