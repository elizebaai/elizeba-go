package resty

import "resty.dev/v3"

type RequestOption func(*resty.Request) *resty.Request

func WithRequestOptions(opts ...RequestOption) RequestOption {
	return func(req *resty.Request) *resty.Request {
		for _, opt := range opts {
			req = opt(req)
		}
		return req
	}
}
