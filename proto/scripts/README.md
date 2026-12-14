# Scripts 

This folder contains scripts used to modify import paths and packages of proto and go files

## 1. Go package option in proto files

- `remove_go_package.py`: remove the `option go_package=` statement of the target `.proto` file(s)
    - Helper: `python remove_go_package.py -h`
    - Standard usage: `python remove_go_package.py -f path_to_file` or `python remove_go_package.py -r path_to_dir`
- `add_go_package.py`: add the provided package as `option go_package=...` to the `.proto` file(s)
    - Helper: `python add_go_package.py -h`
    - Standard usage: `python add_go_package.py -f path_to_file go_package` or `python remove_go_package.py -r path_to_dir go_package` 

## 2. Replace import statements in Go files

- `replace_import_go.py`: replace import statements in `.go` files
    - Helper: `python replace_import_go.py -h`
    - Standard usage: see helper examples
