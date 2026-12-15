module example.com/app

go 1.23.0

require (
	example.com/a v1.0.0
	example.com/b v1.0.0
)

replace example.com/a => ./local-a

replace example.com/b => example.com/a v1.0.0

replace example.com/b v1.0.0 => ./local-b
