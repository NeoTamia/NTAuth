/** One entry of `UiMenu`. */
export interface MenuItem {
  label: string;
  onSelect: () => void;
  tone?: "danger";
  disabled?: boolean;
  separatorBefore?: boolean;
}

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}
