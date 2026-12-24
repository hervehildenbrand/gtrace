package trace

// ExtractOriginalTTL extracts the TTL (IPv4, byte 8) or Hop Limit (IPv6,
// byte 7) field from an original IP header contained in an ICMP error
// response's body.Data. Returns -1 if data is too short or the IP version is
// unknown.
func ExtractOriginalTTL(data []byte) int {
	if len(data) == 0 {
		return -1
	}
	switch data[0] >> 4 {
	case 4:
		if len(data) < 9 {
			return -1
		}
		return int(data[8])
	case 6:
		if len(data) < 8 {
			return -1
		}
		return int(data[7])
	default:
		return -1
	}
}

// IsTTLManipulated compares the TTL we sent with the TTL returned in the
// ICMP error's original datagram. For Time Exceeded responses, routers
// typically return TTL=1 or TTL=0 (they decremented it to 0 before
// sending the error). A value significantly different suggests a middlebox
// modified the TTL.
func IsTTLManipulated(sentTTL, originalTTL int) bool {
	if sentTTL <= 0 || originalTTL < 0 {
		return false
	}
	// Normal: original TTL should be 0 or 1 (router decremented our sent TTL to 0)
	// Some routers return the value before decrement (1), some after (0)
	return originalTTL != 0 && originalTTL != 1
}
