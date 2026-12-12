package network

func (device *Device) allows(packet Packet) bool {
	for _, rule := range device.ACL {
		if rule.matches(packet) {
			return rule.Action == "allow"
		}
	}
	return len(device.ACL) == 0
}

func (rule ACLRule) matches(packet Packet) bool {
	if rule.Protocol != "ip" && rule.Protocol != packet.Protocol {
		return false
	}
	if !rule.Source.Contains(packet.Source) || !rule.Destination.Contains(packet.Destination) {
		return false
	}
	return rule.Port == nil || (packet.Port != nil && *rule.Port == *packet.Port)
}
