package errors

import "fmt"

type Option func(*options)

type options struct {
	withMessage string
	withCode    Code
}

func getDefaultOptions() options {
	return options{
		withMessage: "",
		withCode:    CodeUnknown,
	}
}

func WithMessage(msg string, msgArgs ...any) Option {
	return func(opts *options) {
		if len(msgArgs) > 0 {
			opts.withMessage = fmt.Sprintf(msg, msgArgs...)
		} else {
			opts.withMessage = msg
		}
	}
}

// getOpts - iterate the inbound Options and return a struct
func getOpts(opt ...Option) options {
	opts := getDefaultOptions()
	for _, o := range opt {
		if o != nil {
			o(&opts)
		}
	}
	return opts
}

func WithCode(code Code) Option {
	return func(o *options) {
		o.withCode = code
	}
}
