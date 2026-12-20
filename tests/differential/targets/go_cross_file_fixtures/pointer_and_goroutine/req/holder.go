package req

type Holder struct {
	Cmd  string
	Safe string
}

func (h *Holder) SetCmd(cmd string) {
	h.Cmd = cmd
}
