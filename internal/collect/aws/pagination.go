package aws

import (
	"errors"
	"fmt"
)

// errRepeatedPageToken marks a listing whose server returned the token it was
// just sent: following it would loop forever, and stopping would pass off a
// truncated listing as complete.
var errRepeatedPageToken = errors.New("pagination token repeated")

// lastPage reports whether a response's continuation token ends the listing.
// Some servers (LocalStack's ssm.ListDocuments) send "" rather than nil on the
// last page, so a bare nil check never terminates.
func lastPage(next *string) bool {
	return next == nil || *next == ""
}

// checkTokenAdvanced errors when the next token equals the one just sent.
// Call it on a non-final page, before the loop adopts next.
func checkTokenAdvanced(sent, next *string) error {
	if sent != nil && next != nil && *sent == *next {
		return fmt.Errorf("%w: %q", errRepeatedPageToken, *next)
	}
	return nil
}
