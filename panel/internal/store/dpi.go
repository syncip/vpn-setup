package store

import "strings"

// Verkehrsanalyse (Tabelle dpi_traffic): eine Zeile je Stunde, Zugang, Ziel, Anwendung, Protokoll, Land, Ausgang.

type DPIKey struct {
	User, Peer int64
	App, Host  string
	Proto, CC  string
	Exit       int64 // 0 = direkt, -1 = unbekannt
}

type DPIVal struct {
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Conns int64 `json:"conns"`
}

func (v *DPIVal) Add(o DPIVal) { v.Up, v.Down, v.Conns = v.Up+o.Up, v.Down+o.Down, v.Conns+o.Conns }

// AddDPI bucht Verkehr in einem Rutsch auf eine Stunde.
func (s *Store) AddDPI(ts int64, rows map[DPIKey]*DPIVal) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT INTO dpi_traffic (hour, user_id, peer_id, app, host, proto, cc, exit_id, up, down, conns) VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down, conns=conns+excluded.conns`)
	if err != nil {
		return err
	}
	defer st.Close()
	for k, v := range rows {
		if _, err := st.Exec(ts-ts%3600, k.User, k.Peer, k.App, k.Host, k.Proto, k.CC, k.Exit, v.Up, v.Down, v.Conns); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DPIFilter: Auswahl für die Auswertung (leer = alles).
type DPIFilter struct {
	Since, Until int64
	User, Peer   int64
	Apps         []string // eine Anwendung oder alle einer Kategorie
	Host         string
	Proto, CC    string
	Exit         *int64
}

func (f DPIFilter) where() (string, []any) {
	w, args := []string{"hour >= ?", "hour < ?"}, []any{f.Since - f.Since%3600, f.Until}
	add := func(c string, v any) { w, args = append(w, c), append(args, v) }
	if f.User != 0 {
		add("user_id = ?", f.User)
	}
	if f.Peer != 0 {
		add("peer_id = ?", f.Peer)
	}
	if f.Apps != nil {
		w = append(w, "app IN (''"+strings.Repeat(",?", len(f.Apps))+")")
		empty := false
		for _, a := range f.Apps {
			args = append(args, a)
			empty = empty || a == ""
		}
		if !empty {
			w = append(w, "app != ''")
		}
	}
	if f.Host != "" {
		add("host = ?", f.Host)
	}
	if f.Proto != "" {
		add("proto = ?", f.Proto)
	}
	if f.CC != "" {
		add("cc = ?", f.CC)
	}
	if f.Exit != nil {
		add("exit_id = ?", *f.Exit)
	}
	return " WHERE " + strings.Join(w, " AND "), args
}

// DPISum: Summen je Kombination im Zeitraum.
func (s *Store) DPISum(f DPIFilter) (map[DPIKey]DPIVal, error) {
	w, args := f.where()
	rows, err := s.db.Query(`SELECT user_id, peer_id, app, host, proto, cc, exit_id, SUM(up), SUM(down), SUM(conns) FROM dpi_traffic`+w+
		` GROUP BY user_id, peer_id, host, app, proto, cc, exit_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[DPIKey]DPIVal{}
	for rows.Next() {
		var k DPIKey
		var v DPIVal
		if err := rows.Scan(&k.User, &k.Peer, &k.App, &k.Host, &k.Proto, &k.CC, &k.Exit, &v.Up, &v.Down, &v.Conns); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// DPIHour: Verkehr einer Anwendung in einer Stunde.
type DPIHour struct {
	Hour int64
	App  string
	DPIVal
}

// DPISeries: Verlauf je Stunde und Anwendung.
func (s *Store) DPISeries(f DPIFilter) ([]DPIHour, error) {
	w, args := f.where()
	rows, err := s.db.Query(`SELECT hour, app, SUM(up), SUM(down), SUM(conns) FROM dpi_traffic`+w+` GROUP BY hour, app ORDER BY hour`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DPIHour
	for rows.Next() {
		var h DPIHour
		if err := rows.Scan(&h.Hour, &h.App, &h.Up, &h.Down, &h.Conns); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneDPI löscht alles vor dem Zeitpunkt (0 = alles).
func (s *Store) PruneDPI(before int64) error {
	if before <= 0 {
		_, err := s.db.Exec(`DELETE FROM dpi_traffic`)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM dpi_traffic WHERE hour < ?`, before)
	return err
}

// ForgetDPI löscht die Aufzeichnung einzelner Nutzer (von der Analyse ausgenommen).
func (s *Store) ForgetDPI(user int64) error {
	_, err := s.db.Exec(`DELETE FROM dpi_traffic WHERE user_id = ?`, user)
	return err
}

// PeerTrafficRange: gesamter gezählter Verkehr im Zeitraum (für den Anteil, den die Analyse zuordnen konnte).
func (s *Store) PeerTrafficRange(since, until, user, peer int64) (n int64, err error) {
	q, args := `SELECT COALESCE(SUM(up+down),0) FROM traffic WHERE hour >= ? AND hour < ?`, []any{since - since%3600, until}
	if user != 0 {
		q, args = q+` AND user_id = ?`, append(args, user)
	}
	if peer != 0 {
		q, args = q+` AND peer_id = ?`, append(args, peer)
	}
	err = s.db.QueryRow(q, args...).Scan(&n)
	return
}

// DPISince: älteste gespeicherte Stunde (0 = nichts gespeichert).
func (s *Store) DPISince() (h int64) {
	_ = s.db.QueryRow(`SELECT COALESCE(MIN(hour),0) FROM dpi_traffic`).Scan(&h)
	return
}
