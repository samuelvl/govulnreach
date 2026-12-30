package receiver

import "example.com/vulnerable/parser"

type Items []int

func New() Items { return Items{2, 1} }

func (items Items) Len() int { return len(items) }

func (items Items) Swap(i, j int) { items[i], items[j] = items[j], items[i] }

func (items Items) Less(i, j int) bool {
	_, _ = jsonutils.WriteJSON(nil)
	return items[i] < items[j]
}
