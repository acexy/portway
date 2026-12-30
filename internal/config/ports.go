package config

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// PortList stores inclusive intervals without expanding large permissions.
type PortList []PortRange

// UnmarshalYAML checks the lexical form before YAML can coerce numbers or skip null items.
func (ports *PortList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return yamlFieldError("expected a port list")
	}
	ranges := make(PortList, 0, len(node.Content))
	for _, item := range node.Content {
		first, last, interval := strings.Cut(item.Value, "-")
		start, valid := decimalPort(first)
		end := start
		if interval && valid {
			end, valid = decimalPort(last)
			valid = valid && start < end
		}
		if item.Kind != yaml.ScalarNode || !valid ||
			(interval && item.ShortTag() != "!!str") || (!interval && item.ShortTag() != "!!int") {
			return yamlFieldError(fmt.Sprintf("line %d: expected a decimal port or an ascending port range", item.Line))
		}
		ranges = append(ranges, PortRange{Start: start, End: end})
	}
	*ports = ranges
	return nil
}

func decimalPort(value string) (uint16, bool) {
	number, err := strconv.ParseUint(value, 10, 16)
	return uint16(number), err == nil && number != 0 && strconv.FormatUint(number, 10) == value
}

// MarshalYAML uses the same compact syntax for generated configuration and tests.
func (port PortRange) MarshalYAML() (any, error) {
	if port.Start == port.End {
		return port.Start, nil
	}
	return fmt.Sprintf("%d-%d", port.Start, port.End), nil
}
