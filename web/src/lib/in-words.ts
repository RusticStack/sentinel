const NUMBERS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"];
export const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const inWords = (n: number) => NUMBERS[n] ?? n.toLocaleString("en");
