package keys

import (
	"context"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Lookup is the Resolver a receiver uses: its pins first, then another
// source.
//
// When the login has pins, only the pinned keys bind and Next is not asked.
// Otherwise Next answers; with no Next the lookup is ErrNoSource.
type Lookup struct {
	// Pins returns the keys pinned for the login. Nil means none. It is
	// called on every lookup, so a file it reads is read fresh. An error
	// fails the lookup.
	Pins func(ctx context.Context, login string) ([]ssh.PublicKey, error)
	// Next is asked when the login has no pins. Nil means there is no other
	// source.
	Next Resolver
}

// Keys implements Resolver.
func (l Lookup) Keys(ctx context.Context, login, want string) (Set, error) {
	if l.Pins != nil {
		pinned, err := l.Pins(ctx, login)
		if err != nil {
			return Set{}, fmt.Errorf("keys: reading the pins: %w", err)
		}
		if len(pinned) > 0 {
			var set Set
			for _, k := range pinned {
				set.Add(k, SourcePinned)
			}
			return set, nil
		}
	}
	if l.Next == nil {
		return Set{}, ErrNoSource
	}
	return l.Next.Keys(ctx, login, want)
}
