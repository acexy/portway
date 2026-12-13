package protocol

import "io"

// WriteFull handles partial frame writes. Each wire format supplies its
// established error for a stalled writer. Never retry a write reporting an error.
func WriteFull(writer io.Writer, data []byte, stalled error) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 && stalled != nil {
			return stalled
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
