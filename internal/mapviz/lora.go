package mapviz

import "net/http"

// handleLora lists every LoRa node (Meshtastic nodes and LoRaWAN devices)
// with where the map places it and the observer positions that heard it.
func (h *Handler) handleLora(w http.ResponseWriter, r *http.Request) {
	ov, err := h.Store.WithContext(r.Context()).LoraNodes()
	if err != nil {
		serverError(w, "lora", err)
		return
	}
	writeJSON(w, r, ov)
}
