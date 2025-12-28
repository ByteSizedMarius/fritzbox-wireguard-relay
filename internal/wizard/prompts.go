package wizard

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

var reader = bufio.NewReader(os.Stdin)

func PromptString(prompt, defaultValue string) string {
	if defaultValue != "" {
		fmt.Printf("%s [%s]: ", prompt, defaultValue)
	} else {
		fmt.Printf("%s: ", prompt)
	}

	input, err := reader.ReadString('\n')
	if err != nil {
		return defaultValue
	}

	input = strings.TrimSpace(input)
	if input == "" {
		return defaultValue
	}

	return input
}

func PromptIntRange(prompt string, defaultValue, min, max int) int {
	for {
		fmt.Printf("%s [%d] (%d-%d): ", prompt, defaultValue, min, max)

		input, err := reader.ReadString('\n')
		if err != nil {
			return defaultValue
		}

		input = strings.TrimSpace(input)
		if input == "" {
			return defaultValue
		}

		value, err := strconv.Atoi(input)
		if err != nil {
			fmt.Println("Please enter a valid number.")
			continue
		}

		if value < min || value > max {
			fmt.Printf("Please enter a number between %d and %d.\n", min, max)
			continue
		}

		return value
	}
}

func PromptConfirm(prompt string, defaultYes bool) bool {
	defaultStr := "y/N"
	if defaultYes {
		defaultStr = "Y/n"
	}

	fmt.Printf("%s [%s]: ", prompt, defaultStr)

	input, err := reader.ReadString('\n')
	if err != nil {
		return defaultYes
	}

	input = strings.ToLower(strings.TrimSpace(input))
	if input == "" {
		return defaultYes
	}

	return input == "y" || input == "yes"
}

func PromptSelect(prompt string, options []string, defaultIndex int) int {
	fmt.Println(prompt)
	for i, opt := range options {
		marker := "  "
		if i == defaultIndex {
			marker = "* "
		}
		fmt.Printf("%s%d) %s\n", marker, i+1, opt)
	}

	for {
		fmt.Printf("Selection [%d]: ", defaultIndex+1)

		input, err := reader.ReadString('\n')
		if err != nil {
			return defaultIndex
		}

		input = strings.TrimSpace(input)
		if input == "" {
			return defaultIndex
		}

		value, err := strconv.Atoi(input)
		if err != nil || value < 1 || value > len(options) {
			fmt.Printf("Please enter a number between 1 and %d.\n", len(options))
			continue
		}

		return value - 1
	}
}

func PrintHeader(title string) {
	fmt.Println()
	fmt.Println(strings.Repeat("=", 50))
	fmt.Println(title)
	fmt.Println(strings.Repeat("=", 50))
	fmt.Println()
}

func PrintSubHeader(title string) {
	fmt.Println()
	fmt.Println(strings.Repeat("-", 40))
	fmt.Println(title)
	fmt.Println(strings.Repeat("-", 40))
}

func PrintWarning(message string) {
	fmt.Printf("WARNING: %s\n", message)
}

func PrintError(message string) {
	fmt.Printf("ERROR: %s\n", message)
}

func PrintSuccess(message string) {
	fmt.Printf("SUCCESS: %s\n", message)
}

func WaitForEnter(prompt string) {
	if prompt == "" {
		prompt = "Press Enter to continue..."
	}
	fmt.Print(prompt)
	reader.ReadString('\n')
}

// PromptMultiLine reads until two consecutive empty lines
func PromptMultiLine(prompt string) string {
	fmt.Println(prompt)
	fmt.Println("(paste content, then press Enter twice to finish)")
	fmt.Println()

	var lines []string
	consecutiveEmpty := 0

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}

		line = strings.TrimRight(line, "\r\n")

		if line == "" {
			consecutiveEmpty++
			if consecutiveEmpty >= 2 && len(lines) > 0 {
				// Two consecutive empty lines = done
				break
			}
			lines = append(lines, line) // Keep single empty lines (they're part of config)
			continue
		}

		consecutiveEmpty = 0
		lines = append(lines, line)
	}

	// Trim trailing empty lines
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	return strings.Join(lines, "\n")
}
