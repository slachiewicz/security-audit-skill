package scan

// stripCommentsAndStrings replaces comments and string contents with spaces,
// keeping line structure, so a keyword in prose or in a string literal is not
// reported as code. syntax is "lean" or "tla".
func stripCommentsAndStrings(text []uint16, syntax string) []uint16 {
	lineComment := [2]uint16{'\\', '*'}
	blockOpen := [2]uint16{'(', '*'}
	blockClose := [2]uint16{'*', ')'}
	if syntax == "lean" {
		lineComment = [2]uint16{'-', '-'}
		blockOpen = [2]uint16{'/', '-'}
		blockClose = [2]uint16{'-', '/'}
	}
	starts := func(pair [2]uint16, index int) bool {
		return index+1 < len(text) && text[index] == pair[0] && text[index+1] == pair[1]
	}

	output := make([]uint16, 0, len(text))
	depth := 0
	inString := false
	for index := 0; index < len(text); {
		character := text[index]
		switch {
		case character == '\n':
			output = append(output, '\n')
			inString = false
			index++
		case depth > 0:
			switch {
			case starts(blockOpen, index):
				depth++
				output = append(output, ' ', ' ')
				index += 2
			case starts(blockClose, index):
				depth--
				output = append(output, ' ', ' ')
				index += 2
			default:
				output = append(output, ' ')
				index++
			}
		case inString:
			if character == '\\' && index+1 < len(text) && text[index+1] != '\n' {
				output = append(output, ' ', ' ')
				index += 2
			} else {
				if character == '"' {
					inString = false
					output = append(output, '"')
				} else {
					output = append(output, ' ')
				}
				index++
			}
		case syntax == "lean" && character == '\'' && index+2 < len(text) && text[index+1] == '"' && text[index+2] == '\'':
			output = append(output, ' ', ' ', ' ')
			index += 3
		case starts(blockOpen, index):
			depth = 1
			output = append(output, ' ', ' ')
			index += 2
		case starts(lineComment, index):
			for index < len(text) && text[index] != '\n' {
				output = append(output, ' ')
				index++
			}
		default:
			if character == '"' {
				inString = true
			}
			output = append(output, character)
			index++
		}
	}
	return output
}
