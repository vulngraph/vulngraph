package cloudflare

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const maxPages = 1000

// readAll reads every page of a list endpoint and fails unless the pages add
// up to the total Cloudflare reports. Some endpoints omit total_pages, so it
// is derived from total_count when absent.
func readAll[T any](ctx context.Context, c *Collector, path, token string, perPage int) ([]T, error) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	var all []T
	total := -1
	for page := 1; page <= maxPages; page++ {
		rows, info, err := read[[]T](ctx, c, path+sep+"page="+strconv.Itoa(page)+"&per_page="+strconv.Itoa(perPage), token)
		if err != nil {
			return nil, err
		}
		if info != nil && info.Pages == nil && info.Total != nil {
			pages := (*info.Total + perPage - 1) / perPage
			info.Pages = &pages
		}
		if !validPage(info, page, len(rows), total) {
			return nil, fmt.Errorf("cloudflare: inconsistent pagination on page %d", page)
		}
		total = *info.Total
		all = append(all, rows...)
		if page >= *info.Pages {
			if len(all) != total {
				return nil, fmt.Errorf("cloudflare: list ended after %d of %d items", len(all), total)
			}
			return all, nil
		}
		if len(rows) == 0 {
			return nil, fmt.Errorf("cloudflare: empty intermediate page %d", page)
		}
	}
	return nil, fmt.Errorf("cloudflare: page limit exceeded")
}
