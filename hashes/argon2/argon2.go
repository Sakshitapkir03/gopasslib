// Package argon2 implements the interface for the argon2 password hashing
// algorithm.
package argon2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"

	pb "github.com/ColtonProvias/gopasslib/proto"
	"golang.org/x/crypto/argon2"
)

// Temporary error sentinel for use during development.
// TODO: Remove once this module has been completed.
var errUnimplemented = errors.New("unimplemented")

// ErrInvalid denotes invalid Argon2 parameters or a serialized hash.
var ErrInvalid = errors.New("invalid")

// ErrPasswordMismatch denotes a password that does not match the stored hash.
var ErrPasswordMismatch = errors.New("password mismatch")

// Variant defines the argon2 variant to use. The default should be VariantID.
type Variant int

// Argon2 variants. VariantID is recommended if uncertain of which to use.
const (
	variantUndefined Variant = iota
	// VariantI specifies the Argon2i algorithm variant.
	VariantI
	// VariantID specifies the Argon2id algorithm variant.
	VariantID
)

const version = 0x13

const (
	defaultVariant    = VariantID
	defaultHashLength = 32
	defaultSaltLength = 16
	defaultTime       = 1
	defaultMemory     = 64 * 1024
	defaultThreads    = 4
)

func variantToProto(v Variant) pb.PasswordArgon2_Variant {
	switch v {
	case VariantI:
		return pb.PasswordArgon2_VARIANT_I
	case VariantID:
		return pb.PasswordArgon2_VARIANT_ID
	default:
		return pb.PasswordArgon2_VARIANT_UNDEFINED
	}
}

func protoToVariant(enum pb.PasswordArgon2_Variant) Variant {
	switch enum {
	case pb.PasswordArgon2_VARIANT_I:
		return VariantI
	case pb.PasswordArgon2_VARIANT_ID:
		return VariantID
	default:
		return variantUndefined
	}
}

// Params configures parameters to be used during Argon2 hashing.
type Params struct {
	HashLength uint
	SaltLength uint
	Time       uint
	MemoryKiB  uint
	Threads    uint
	Variant    Variant
}

func (p *Params) applyDefaults() {
	if p.Variant == variantUndefined {
		p.Variant = defaultVariant
	}

	if p.HashLength == 0 {
		p.HashLength = defaultHashLength
	}

	if p.SaltLength == 0 {
		p.SaltLength = defaultSaltLength
	}

	if p.Time == 0 {
		p.Time = defaultTime
	}

	if p.MemoryKiB == 0 {
		p.MemoryKiB = defaultMemory
	}

	if p.Threads == 0 {
		p.Threads = defaultThreads
	}
}

// Hasher is used to work with Argon2 passwords.
type Hasher struct {
	hashLength uint
	saltLength uint
	time       uint
	memoryKiB  uint
	threads    uint
	variant    Variant
}

// HashedPassword contains a hashed Argon2 password.
type HashedPassword struct {
	hasher  *Hasher
	variant Variant
	hash    []byte
	salt    []byte
	time    uint32
	memory  uint32
	threads uint32
}

// New constructs a new Argon2 hasher instance.
func New(params Params) (*Hasher, error) {
	params.applyDefaults()

	if params.Variant != VariantI && params.Variant != VariantID {
		return nil, fmt.Errorf("%w: unsupported variant", ErrInvalid)
	}

	if params.Threads > math.MaxUint8 {
		return nil, fmt.Errorf("%w: threads exceeds maximum value %d (got %d)", ErrInvalid, math.MaxUint8, params.Threads)
	}

	if params.Time > math.MaxUint32 {
		return nil, fmt.Errorf("%w: time exceeds maximum value %d (got %d)", ErrInvalid, uint64(math.MaxUint32), params.Time)
	}

	if params.MemoryKiB > math.MaxUint32 {
		return nil, fmt.Errorf("%w: memory exceeds maximum value %d KiB (got %d)", ErrInvalid, uint64(math.MaxUint32), params.MemoryKiB)
	}

	if uint64(params.MemoryKiB) > uint64(math.MaxInt)/1024 {
		return nil, fmt.Errorf("%w: memory exceeds maximum value %d KiB (got %d)", ErrInvalid, math.MaxInt/1024, params.MemoryKiB)
	}

	if params.HashLength > math.MaxInt32 {
		return nil, fmt.Errorf("%w: hash length exceeds maximum value %d (got %d)", ErrInvalid, math.MaxInt32, params.HashLength)
	}

	if params.SaltLength > math.MaxInt32 {
		return nil, fmt.Errorf("%w: salt length exceeds maximum value %d (got %d)", ErrInvalid, math.MaxInt32, params.SaltLength)
	}

	// RFC 9106, Section 3.1: memory size must be at least 8 times the degree of parallelism.
	if params.MemoryKiB < 8*params.Threads {
		return nil, fmt.Errorf("%w: memory must be at least %d KiB (got %d)", ErrInvalid, 8*params.Threads, params.MemoryKiB)
	}

	return &Hasher{
		hashLength: params.HashLength,
		saltLength: params.SaltLength,
		time:       params.Time,
		threads:    params.Threads,
		memoryKiB:  params.MemoryKiB,
		variant:    params.Variant,
	}, nil
}

func deriveKey(variant Variant, input, salt []byte, time, memory uint32, threads uint8, hashLength uint32) ([]byte, error) {
	if uint64(len(input)) > math.MaxUint32 {
		return nil, ErrInvalid
	}

	if memory < 8*uint32(threads) {
		return nil, ErrInvalid
	}

	if uint64(memory) > uint64(math.MaxInt)/1024 {
		return nil, ErrInvalid
	}

	switch variant {
	case VariantI:
		return argon2.Key(input, salt, time, memory, threads, hashLength), nil
	case VariantID:
		return argon2.IDKey(input, salt, time, memory, threads, hashLength), nil
	default:
		return nil, ErrInvalid
	}
}

// Hash runs the Argon2 algorithm on the provided password.
func (h *Hasher) Hash(ctx context.Context, input []byte) (*HashedPassword, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Return context errors unchanged.
	}

	salt := make([]byte, int(h.saltLength))
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("random generation: %w", err)
	}

	hash, err := deriveKey(h.variant, input, salt, uint32(h.time), uint32(h.memoryKiB), uint8(h.threads), uint32(h.hashLength))
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Return context errors unchanged.
	}

	return &HashedPassword{
		hasher:  h,
		variant: h.variant,
		hash:    hash,
		salt:    salt,
		time:    uint32(h.time),
		memory:  uint32(h.memoryKiB),
		threads: uint32(h.threads),
	}, nil
}

func (h *Hasher) validateMessage(msg *pb.PasswordArgon2) error {
	var errs []error

	if protoToVariant(msg.GetVariant()) == variantUndefined {
		errs = append(errs, fmt.Errorf("%w: unsupported variant", ErrInvalid))
	}

	if len(msg.GetHash()) == 0 {
		errs = append(errs, fmt.Errorf("%w: empty hash", ErrInvalid))
	}

	if len(msg.GetHash()) > math.MaxInt32 {
		errs = append(errs, fmt.Errorf("%w: hash length exceeds maximum value %d (got %d)", ErrInvalid, math.MaxInt32, len(msg.GetHash())))
	}

	if len(msg.GetSalt()) == 0 {
		errs = append(errs, fmt.Errorf("%w: empty salt", ErrInvalid))
	}

	if len(msg.GetSalt()) > math.MaxInt32 {
		errs = append(errs, fmt.Errorf("%w: salt length exceeds maximum value %d (got %d)", ErrInvalid, math.MaxInt32, len(msg.GetSalt())))
	}

	if msg.GetThreads() == 0 {
		errs = append(errs, fmt.Errorf("%w: threads must be greater than 0", ErrInvalid))
	}

	if msg.GetThreads() > math.MaxUint8 {
		errs = append(errs, fmt.Errorf("%w: threads exceeds maximum value %d (got %d)", ErrInvalid, math.MaxUint8, msg.GetThreads()))
	}

	if msg.GetTime() == 0 {
		errs = append(errs, fmt.Errorf("%w: time must be greater than 0", ErrInvalid))
	}

	if msg.GetMemoryKib() == 0 {
		errs = append(errs, fmt.Errorf("%w: memory must be greater than 0", ErrInvalid))
	}

	if msg.GetVersion() != version {
		errs = append(errs, fmt.Errorf("%w: only version 0x13 is supported, got 0x%x", ErrInvalid, msg.GetVersion()))
	}

	return errors.Join(errs...)
}

// FromMessage converts the Argon2 proto message into a HashedPassword instance.
// Callers must ensure that serialized hashing parameters come from a trusted
// source or enforce appropriate resource limits before verification.
func (h *Hasher) FromMessage(msg *pb.PasswordArgon2) (*HashedPassword, error) {
	if err := h.validateMessage(msg); err != nil {
		return nil, fmt.Errorf("invalid proto message: %w", err)
	}

	hashed := &HashedPassword{
		hasher:  h,
		variant: protoToVariant(msg.GetVariant()),
		hash:    bytes.Clone(msg.GetHash()),
		salt:    bytes.Clone(msg.GetSalt()),
		memory:  msg.GetMemoryKib(),
		time:    msg.GetTime(),
		threads: msg.GetThreads(),
	}

	return hashed, nil
}

// FromString converts an Argon2 password from PHC format into a HashedPassword
// instance.
func (h *Hasher) FromString(_ string) (*HashedPassword, error) {
	return nil, errUnimplemented
}

// Verify compares a given password against the stored password.
func (hp *HashedPassword) Verify(ctx context.Context, input []byte) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Return context errors unchanged.
	}

	hash, err := deriveKey(hp.variant, input, hp.salt, hp.time, hp.memory, uint8(hp.threads), uint32(len(hp.hash)))
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Return context errors unchanged.
	}

	if subtle.ConstantTimeCompare(hash, hp.hash) != 1 {
		return ErrPasswordMismatch
	}

	return nil
}

// ProtoMessage dumps the hashed password to a proto message for serialization.
func (hp *HashedPassword) ProtoMessage() *pb.PasswordArgon2 {
	return &pb.PasswordArgon2{
		Variant:   variantToProto(hp.variant),
		Version:   version,
		Hash:      bytes.Clone(hp.hash),
		Salt:      bytes.Clone(hp.salt),
		Time:      hp.time,
		Threads:   hp.threads,
		MemoryKib: hp.memory,
	}
}

// String dumps the hashed password to a PHC formatted string.
func (hp *HashedPassword) String() string {
	return ""
}
