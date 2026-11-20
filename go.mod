module github.com/jiwei-cairn/cairn-hub

go 1.24

require github.com/jiwei-cairn/cairn-pkg v0.0.0

// cairn-pkg 尚未发布：本地兄弟目录 replace（模块发布后移除，改用正式版本）。
replace github.com/jiwei-cairn/cairn-pkg => ../cairn-pkg
