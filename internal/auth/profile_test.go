package auth

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func TestUpdateProfileUpdatesDisplayNameAndAudits(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	updated, err := test.service.UpdateProfile(
		context.Background(),
		actor,
		testClient(),
		UpdateProfileRequest{DisplayName: new("  Alice Example  "), Version: user.Version},
	)
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.User.DisplayName != "Alice Example" {
		t.Errorf("updated display name = %q, want trimmed Alice Example", updated.User.DisplayName)
	}
	if updated.User.Email != testEmail {
		t.Errorf("updated email = %q, want unchanged %q", updated.User.Email, testEmail)
	}
	if updated.User.Version != user.Version+1 {
		t.Errorf("updated version = %d, want %d", updated.User.Version, user.Version+1)
	}
	if len(updated.Roles) != 1 || updated.Roles[0] != RoleAdmin {
		t.Errorf("updated roles = %v, want [%s]", updated.Roles, RoleAdmin)
	}
	stored := storedUser(t, test.database, user.ID)
	if stored.DisplayName != "Alice Example" || stored.Email != testEmail {
		t.Errorf("stored user = %+v, want new display name and unchanged email", stored)
	}

	events := authEventsNamed(t, test.database, user.ID, "simple_siem.user.updated")
	if len(events) != 1 {
		t.Fatalf("profile update wrote %d audit events, want 1", len(events))
	}
	event := events[0]
	if event.EventOutcome != "SUCCESS" || event.ActorType != "USER" {
		t.Errorf("profile audit = %s/%s, want SUCCESS/USER", event.EventOutcome, event.ActorType)
	}
	if event.ActorID == nil || *event.ActorID != user.ID {
		t.Errorf("profile audit actor = %v, want %q", event.ActorID, user.ID)
	}
	if event.ActorSessionID == nil || *event.ActorSessionID != actor.SessionID {
		t.Errorf("profile audit session = %v, want %q", event.ActorSessionID, actor.SessionID)
	}
	if event.TargetType != "USER" || event.TargetID != user.ID || event.Action != "update_profile" {
		t.Errorf("profile audit target = %q/%q action %q, want USER/%q update_profile",
			event.TargetType, event.TargetID, event.Action, user.ID)
	}
	changes := storedChanges(t, event)
	before, _ := changes["before"].(map[string]any)
	after, _ := changes["after"].(map[string]any)
	if before["displayName"] != "Admin User" || after["displayName"] != "Alice Example" {
		t.Errorf("profile audit changes = %v, want display name before/after", changes)
	}
	if strings.Contains(string(event.Changes), testEmail) || strings.Contains(string(event.Changes), testPassword) {
		t.Errorf("profile audit changes contain the email or password: %s", event.Changes)
	}
}

func TestUpdateProfileRejectsInvalidInputAndStaleVersion(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	eventsBefore := countRows(t, test.database, "audit_events")

	invalid := []struct {
		name    string
		request UpdateProfileRequest
		want    error
	}{
		{"missing display name", UpdateProfileRequest{Version: user.Version}, ErrInvalidDisplayName},
		{"blank display name", UpdateProfileRequest{DisplayName: new("   "), Version: user.Version}, ErrInvalidDisplayName},
		{"control character", UpdateProfileRequest{DisplayName: new("Ali\tce"), Version: user.Version}, ErrInvalidDisplayName},
		{"too long", UpdateProfileRequest{DisplayName: new(strings.Repeat("a", 201)), Version: user.Version}, ErrInvalidDisplayName},
		{"stale version", UpdateProfileRequest{DisplayName: new("Alice Example"), Version: user.Version - 1}, ErrVersionConflict},
	}
	for _, testCase := range invalid {
		t.Run(testCase.name, func(t *testing.T) {
			updated, err := test.service.UpdateProfile(
				context.Background(), actor, testClient(), testCase.request,
			)
			if !errors.Is(err, testCase.want) {
				t.Fatalf("UpdateProfile error = %v, want %v", err, testCase.want)
			}
			if updated.User.ID != "" {
				t.Errorf("failed UpdateProfile returned a user: %+v", updated)
			}
		})
	}
	if stored := storedUser(t, test.database, user.ID); stored.DisplayName != "Admin User" || stored.Version != user.Version {
		t.Errorf("stored user changed after rejected updates: %+v", stored)
	}
	if got := countRows(t, test.database, "audit_events"); got != eventsBefore {
		t.Errorf("audit events = %d after rejected updates, want %d", got, eventsBefore)
	}

	if err := test.database.Exec("UPDATE users SET status = ? WHERE id = ?", StatusDisabled, user.ID).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, err := test.service.UpdateProfile(
		context.Background(), actor, testClient(),
		UpdateProfileRequest{DisplayName: new("Alice Example"), Version: user.Version},
	); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("UpdateProfile for a disabled user = %v, want ErrUnauthenticated", err)
	}
	if got := countRows(t, test.database, "audit_events"); got != eventsBefore {
		t.Errorf("audit events = %d after a disabled update, want %d", got, eventsBefore)
	}
}

func TestUpdateProfileSameNameIsANoOp(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	eventsBefore := countRows(t, test.database, "audit_events")

	updated, err := test.service.UpdateProfile(
		context.Background(), actor, testClient(),
		UpdateProfileRequest{DisplayName: new("Admin User"), Version: user.Version},
	)
	if err != nil {
		t.Fatalf("UpdateProfile with the same name: %v", err)
	}
	if updated.User.Version != user.Version {
		t.Errorf("version = %d after a no-op, want %d", updated.User.Version, user.Version)
	}
	if got := countRows(t, test.database, "audit_events"); got != eventsBefore {
		t.Errorf("audit events = %d after a no-op, want %d", got, eventsBefore)
	}
}

func TestUpdateAvatarReencodesPNGWithoutMetadata(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	const marker = "secret-metadata-marker"
	original := pngWithTextChunk(t, testImage(12, 8), marker)

	updatedAt, err := test.service.UpdateAvatar(context.Background(), actor, testClient(), original)
	if err != nil {
		t.Fatalf("UpdateAvatar: %v", err)
	}
	if updatedAt.IsZero() {
		t.Error("UpdateAvatar returned a zero timestamp")
	}
	avatar, err := test.service.Avatar(context.Background(), actor)
	if err != nil {
		t.Fatalf("Avatar: %v", err)
	}
	if !bytes.HasPrefix(avatar.Image, []byte("\x89PNG\r\n\x1a\n")) {
		t.Errorf("stored avatar is not a PNG: % x", avatar.Image[:min(len(avatar.Image), 8)])
	}
	if bytes.Contains(avatar.Image, []byte(marker)) {
		t.Error("re-encoded avatar still contains the original metadata")
	}
	decoded, format, err := image.Decode(bytes.NewReader(avatar.Image))
	if err != nil || format != "png" {
		t.Fatalf("stored avatar decode = %q, %v; want png", format, err)
	}
	if decoded.Bounds().Dx() != 12 || decoded.Bounds().Dy() != 8 {
		t.Errorf("stored avatar bounds = %v, want 12x8", decoded.Bounds())
	}
	wantPixel := testImage(12, 8).At(3, 4)
	if got := decoded.At(3, 4); got != wantPixel {
		t.Errorf("stored pixel = %v, want %v", got, wantPixel)
	}

	storedUpdatedAt, err := test.service.AvatarUpdatedAt(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("AvatarUpdatedAt: %v", err)
	}
	if storedUpdatedAt == nil || storedUpdatedAt.IsZero() {
		t.Errorf("AvatarUpdatedAt = %v, want a timestamp", storedUpdatedAt)
	}

	events := authEventsNamed(t, test.database, user.ID, "simple_siem.user.avatar_updated")
	if len(events) != 1 {
		t.Fatalf("avatar update wrote %d audit events, want 1", len(events))
	}
	event := events[0]
	if event.ActorID == nil || *event.ActorID != user.ID || event.ActorSessionID == nil ||
		*event.ActorSessionID != actor.SessionID {
		t.Errorf("avatar audit actor/session = %v/%v, want %q/%q",
			event.ActorID, event.ActorSessionID, user.ID, actor.SessionID)
	}
	if event.TargetType != "USER" || event.TargetID != user.ID || event.Action != "update_avatar" {
		t.Errorf("avatar audit target = %q/%q action %q, want USER/%q update_avatar",
			event.TargetType, event.TargetID, event.Action, user.ID)
	}
	if strings.Contains(string(event.Changes), marker) {
		t.Errorf("avatar audit contains the image metadata: %s", event.Changes)
	}
}

func TestUpdateAvatarAcceptsJPEGAndGIF(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		image func() []byte
		want  string
	}{
		{"jpeg", func() []byte { return testJPEG(t, 10, 6) }, "10x6"},
		{"gif", func() []byte { return testGIF(t, 7, 5) }, "7x5"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			test := newTestService(t)
			test.createAdmin(t, testEmail)
			login := test.login(t, testEmail, testPassword)
			actor, err := test.service.Authenticate(context.Background(), login.Token)
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			if _, err := test.service.UpdateAvatar(
				context.Background(), actor, testClient(), testCase.image(),
			); err != nil {
				t.Fatalf("UpdateAvatar(%s): %v", testCase.name, err)
			}
			avatar, err := test.service.Avatar(context.Background(), actor)
			if err != nil {
				t.Fatalf("Avatar: %v", err)
			}
			decoded, format, err := image.Decode(bytes.NewReader(avatar.Image))
			if err != nil || format != "png" {
				t.Fatalf("stored avatar decode = %q, %v; want re-encoded png", format, err)
			}
			if got := fmt.Sprintf("%dx%d", decoded.Bounds().Dx(), decoded.Bounds().Dy()); got != testCase.want {
				t.Errorf("stored avatar bounds = %s, want %s", got, testCase.want)
			}
		})
	}
}

func TestUpdateAvatarRejectsUnsafeImages(t *testing.T) {
	test := newTestService(t)
	test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if _, err := test.service.UpdateAvatar(context.Background(), actor, testClient(), testPNG(t, 6, 6)); err != nil {
		t.Fatalf("initial avatar upload: %v", err)
	}
	before, err := test.service.Avatar(context.Background(), actor)
	if err != nil {
		t.Fatalf("initial Avatar: %v", err)
	}
	eventsBefore := countRows(t, test.database, "audit_events")

	validPNG := testPNG(t, 6, 6)
	tests := []struct {
		name  string
		image []byte
		want  error
	}{
		{"empty", nil, ErrAvatarInvalid},
		{"plain text", []byte("not an image"), ErrAvatarFormat},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), ErrAvatarFormat},
		{"webp", append([]byte("RIFF\x00\x00\x00\x00WEBP"), make([]byte, 20)...), ErrAvatarFormat},
		{"oversized bytes", make([]byte, MaxAvatarImageBytes+1), ErrAvatarTooLarge},
		{"too many pixels", testPalettedPNG(t, 1100, 1000), ErrAvatarDimensions},
		{"too wide", testPalettedPNG(t, MaxAvatarDimension+1, 1), ErrAvatarDimensions},
		{"truncated png", validPNG[:len(validPNG)-12], ErrAvatarInvalid},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := test.service.UpdateAvatar(
				context.Background(), actor, testClient(), testCase.image,
			); !errors.Is(err, testCase.want) {
				t.Fatalf("UpdateAvatar(%s) error = %v, want %v", testCase.name, err, testCase.want)
			}
		})
	}

	after, err := test.service.Avatar(context.Background(), actor)
	if err != nil {
		t.Fatalf("Avatar after rejected uploads: %v", err)
	}
	if !bytes.Equal(after.Image, before.Image) {
		t.Error("rejected uploads replaced the existing avatar")
	}
	if got := countRows(t, test.database, "audit_events"); got != eventsBefore {
		t.Errorf("audit events = %d after rejected uploads, want %d", got, eventsBefore)
	}
	if got := countRows(t, test.database, "user_avatars"); got != 1 {
		t.Errorf("user_avatars rows = %d after rejected uploads, want 1", got)
	}
}

func TestAvatarIsSelfOnlyAndRemovalClears(t *testing.T) {
	test := newTestService(t)
	alice := test.createAdmin(t, testEmail)
	bob := test.createAdmin(t, "bob@example.com")
	aliceLogin := test.login(t, testEmail, testPassword)
	bobLogin := test.login(t, "bob@example.com", testPassword)
	aliceActor, err := test.service.Authenticate(context.Background(), aliceLogin.Token)
	if err != nil {
		t.Fatalf("Authenticate Alice: %v", err)
	}
	bobActor, err := test.service.Authenticate(context.Background(), bobLogin.Token)
	if err != nil {
		t.Fatalf("Authenticate Bob: %v", err)
	}

	if _, err := test.service.UpdateAvatar(context.Background(), aliceActor, testClient(), testPNG(t, 8, 4)); err != nil {
		t.Fatalf("Alice UpdateAvatar: %v", err)
	}
	if _, err := test.service.UpdateAvatar(context.Background(), bobActor, testClient(), testPNG(t, 10, 6)); err != nil {
		t.Fatalf("Bob UpdateAvatar: %v", err)
	}
	if got := avatarBounds(t, test.service, aliceActor); got != "8x4" {
		t.Errorf("Alice avatar bounds = %s, want 8x4", got)
	}
	if got := avatarBounds(t, test.service, bobActor); got != "10x6" {
		t.Errorf("Bob avatar bounds = %s, want 10x6", got)
	}
	if _, err := test.service.UpdateAvatar(context.Background(), aliceActor, testClient(), testJPEG(t, 14, 10)); err != nil {
		t.Fatalf("Alice replace Avatar: %v", err)
	}
	if got := avatarBounds(t, test.service, aliceActor); got != "14x10" {
		t.Errorf("Alice replaced avatar bounds = %s, want 14x10", got)
	}
	if got := avatarBounds(t, test.service, bobActor); got != "10x6" {
		t.Errorf("Bob avatar bounds after Alice replacement = %s, want 10x6", got)
	}

	if err := test.service.RemoveAvatar(context.Background(), aliceActor, testClient()); err != nil {
		t.Fatalf("RemoveAvatar: %v", err)
	}
	if _, err := test.service.Avatar(context.Background(), aliceActor); !errors.Is(err, ErrAvatarNotFound) {
		t.Errorf("Alice Avatar after removal = %v, want ErrAvatarNotFound", err)
	}
	if updatedAt, err := test.service.AvatarUpdatedAt(context.Background(), alice.ID); err != nil || updatedAt != nil {
		t.Errorf("Alice AvatarUpdatedAt after removal = %v, %v; want nil, nil", updatedAt, err)
	}
	if got := avatarBounds(t, test.service, bobActor); got != "10x6" {
		t.Errorf("Bob avatar bounds after Alice removal = %s, want 10x6", got)
	}
	removedEvents := authEventsNamed(t, test.database, alice.ID, "simple_siem.user.avatar_removed")
	if len(removedEvents) != 1 {
		t.Fatalf("avatar removal wrote %d audit events, want 1", len(removedEvents))
	}
	if err := test.service.RemoveAvatar(context.Background(), aliceActor, testClient()); err != nil {
		t.Fatalf("second RemoveAvatar: %v", err)
	}
	if got := len(authEventsNamed(t, test.database, alice.ID, "simple_siem.user.avatar_removed")); got != 1 {
		t.Errorf("removing a missing avatar wrote %d audit events, want 1 total", got)
	}
	updatedEvents := authEventsNamed(t, test.database, alice.ID, "simple_siem.user.avatar_updated")
	if len(updatedEvents) != 2 {
		t.Errorf("Alice avatar update audit events = %d, want 2 (upload and replacement)", len(updatedEvents))
	}
	if got := len(authEventsNamed(t, test.database, bob.ID, "simple_siem.user.avatar_removed")); got != 0 {
		t.Errorf("Bob got %d avatar removal audit events from Alice", got)
	}
}

func TestAvatarRequiresActiveSessionAndStorageHasLimits(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)
	login := test.login(t, testEmail, testPassword)
	actor, err := test.service.Authenticate(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if err := test.database.Exec("UPDATE users SET status = ? WHERE id = ?", StatusDisabled, user.ID).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, err := test.service.UpdateAvatar(
		context.Background(), actor, testClient(), testPNG(t, 4, 4),
	); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("UpdateAvatar for a disabled user = %v, want ErrUnauthenticated", err)
	}

	if err := test.database.Exec(
		"UPDATE users SET status = ? WHERE id = ?", StatusActive, user.ID,
	).Error; err != nil {
		t.Fatalf("re-enable user: %v", err)
	}
	if err := test.database.Exec(
		"INSERT INTO user_avatars (user_id, image) VALUES (?, ?)", user.ID, []byte{1},
	).Error; err != nil {
		t.Fatalf("insert valid avatar row: %v", err)
	}
	if err := test.database.Exec(
		"UPDATE user_avatars SET image = ''::bytea WHERE user_id = ?", user.ID,
	).Error; err == nil {
		t.Error("user_avatars accepted an empty image")
	}
	if err := test.database.Exec(
		"UPDATE user_avatars SET image = convert_to(repeat('a', ?), 'UTF8') WHERE user_id = ?",
		MaxAvatarStoredBytes+1, user.ID,
	).Error; err == nil {
		t.Error("user_avatars accepted an image over the stored byte limit")
	}
}

func avatarBounds(t *testing.T, service *Service, actor Actor) string {
	t.Helper()
	avatar, err := service.Avatar(context.Background(), actor)
	if err != nil {
		t.Fatalf("Avatar: %v", err)
	}
	decoded, format, err := image.Decode(bytes.NewReader(avatar.Image))
	if err != nil || format != "png" {
		t.Fatalf("decode stored avatar = %q, %v; want png", format, err)
	}
	return fmt.Sprintf("%dx%d", decoded.Bounds().Dx(), decoded.Bounds().Dy())
}

func testImage(width, height int) image.Image {
	picture := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			picture.SetRGBA(x, y, color.RGBA{
				R: uint8((x * 17) % 256),
				G: uint8((y * 29) % 256),
				B: uint8((x + y) % 256),
				A: 255,
			})
		}
	}
	return picture
}

func testPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, testImage(width, height)); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	return buffer.Bytes()
}

func pngWithTextChunk(t *testing.T, picture image.Image, text string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, picture); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	encoded := buffer.Bytes()
	data := append([]byte("Comment\x00"), []byte(text)...)
	chunk := make([]byte, 0, 12+len(data))
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(data)))
	chunk = append(chunk, length[:]...)
	chunk = append(chunk, "tEXt"...)
	chunk = append(chunk, data...)
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], crc32.ChecksumIEEE(append([]byte("tEXt"), data...)))
	chunk = append(chunk, checksum[:]...)
	iendStart := len(encoded) - 12
	result := append([]byte{}, encoded[:iendStart]...)
	result = append(result, chunk...)
	result = append(result, encoded[iendStart:]...)
	return result
}

func testJPEG(t *testing.T, width, height int) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := jpeg.Encode(&buffer, testImage(width, height), &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode JPEG: %v", err)
	}
	return buffer.Bytes()
}

func testGIF(t *testing.T, width, height int) []byte {
	t.Helper()
	palette := color.Palette{color.Black, color.White, color.RGBA{R: 200, G: 40, B: 40, A: 255}}
	picture := image.NewPaletted(image.Rect(0, 0, width, height), palette)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			picture.SetColorIndex(x, y, uint8((x+y)%len(palette)))
		}
	}
	var buffer bytes.Buffer
	if err := gif.Encode(&buffer, picture, nil); err != nil {
		t.Fatalf("encode GIF: %v", err)
	}
	return buffer.Bytes()
}

func testPalettedPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	palette := color.Palette{color.Black, color.White}
	picture := image.NewPaletted(image.Rect(0, 0, width, height), palette)
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, picture); err != nil {
		t.Fatalf("encode paletted PNG: %v", err)
	}
	return buffer.Bytes()
}
