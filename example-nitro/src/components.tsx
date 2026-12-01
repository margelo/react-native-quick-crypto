import { useMemo, type ReactNode } from 'react';
import {
  ScrollView,
  ScrollViewContent,
  TapGestureRecognizer,
  Text,
  View,
  useSafeAreaInsets,
} from 'nitro-ui-renderer';
import type { TestResult } from '../../example/src/types/Results';
import { colors } from '../../example/src/styles/colors';

export { colors };

export function useTap(onTap: (() => void) | undefined) {
  return useMemo(() => {
    const tap = new TapGestureRecognizer();
    tap.onTap = () => onTap?.();
    return [tap];
  }, [onTap]);
}

// ponytail: text glyph stands in for react-native-bouncy-checkbox
export function Checkbox({
  checked,
  onToggle,
  color = colors.blue!,
}: {
  checked: boolean;
  onToggle: () => void;
  color?: string;
}) {
  return (
    <Text
      fontSize={20}
      color={color}
      layout={{ paddingHorizontal: 4 }}
      gestureRecognizers={useTap(onToggle)}>
      {checked ? '☑' : '☐'}
    </Text>
  );
}

export function Button({
  title,
  onPress,
  color = 'blue',
  disabled = false,
}: {
  title: string;
  onPress: () => void;
  color?: string;
  disabled?: boolean;
}) {
  return (
    <View
      layout={{ padding: 10, minWidth: 100, alignItems: 'center' }}
      style={{
        background: colors[color],
        cornerRadius: 5,
        opacity: disabled ? 0.5 : 1,
      }}
      gestureRecognizers={useTap(disabled ? undefined : onPress)}>
      <Text color={colors.white}>{title}</Text>
    </View>
  );
}

export const row = {
  flexDirection: 'row',
  alignItems: 'center',
  gap: 10,
  borderWidth: 1,
  paddingHorizontal: 10,
} as const;
export const rowStyle = { borderColor: colors.gray };

export function Scroll({ children }: { children: ReactNode }) {
  // ponytail: plain ScrollView; switch to List if large result sets get slow.
  // The wrapper clips: Android's ScrollView paints its content past its own edge.
  return (
    <View layout={{ flex: 1, overflow: 'hidden' }}>
      <ScrollView layout={{ flex: 1 }}>
        <ScrollViewContent layout={{ paddingHorizontal: 5 }}>
          {children}
        </ScrollViewContent>
      </ScrollView>
    </View>
  );
}

export function Screen({ children }: { children: ReactNode }) {
  const insets = useSafeAreaInsets();
  return (
    <View
      layout={{
        flex: 1,
        paddingTop: insets.top,
        paddingBottom: insets.bottom,
      }}>
      {children}
    </View>
  );
}

export function TestItem({
  description,
  value = false,
  count,
  results = [],
  onToggle,
  onOpen,
  isFooter = false,
  passCount,
  failCount,
}: {
  description: string;
  value?: boolean;
  count: number;
  results?: TestResult[];
  onToggle?: (description: string) => void;
  onOpen?: () => void;
  isFooter?: boolean;
  passCount?: number;
  failCount?: number;
}) {
  const pass = isFooter
    ? (passCount ?? 0)
    : results.filter(r => r.type === 'correct').length;
  const fail = isFooter
    ? (failCount ?? 0)
    : results.filter(r => r.type === 'incorrect').length;
  const cell = { flex: 1 } as const;
  return (
    <View layout={{ ...row, marginVertical: -1 }} style={rowStyle}>
      {isFooter ? (
        <Text
          fontSize={14}
          layout={{ paddingHorizontal: 6, paddingVertical: 4 }}>
          ⏱️
        </Text>
      ) : (
        <Checkbox checked={value} onToggle={() => onToggle?.(description)} />
      )}
      <View
        layout={{ flex: 1, flexDirection: 'row' }}
        gestureRecognizers={useTap(onOpen)}>
        <Text fontSize={11} numberOfLines={1} layout={{ flex: 8 }}>
          {description}
        </Text>
        <Text
          fontSize={11}
          numberOfLines={1}
          textAlign="end"
          color={colors.green}
          layout={cell}>
          {isFooter ? String(pass) : pass ? String(pass) : ''}
        </Text>
        <Text
          fontSize={11}
          numberOfLines={1}
          textAlign="end"
          color={colors.red}
          layout={cell}>
          {isFooter ? String(fail) : fail ? String(fail) : ''}
        </Text>
        <Text fontSize={11} numberOfLines={1} textAlign="end" layout={cell}>
          {String(count)}
        </Text>
      </View>
    </View>
  );
}

export function ResultItem({ result }: { result: TestResult }) {
  if (result.type === 'grouping') {
    return (
      <View
        layout={{ borderWidth: 1, margin: 10, padding: 5 }}
        style={{ cornerRadius: 5, borderColor: colors.darkgray }}>
        <Text>{`↘️ ${result.description}`}</Text>
      </View>
    );
  }
  if (result.type === 'correct') {
    return (
      <Text
        fontSize={9}
        layout={{
          paddingHorizontal: 5,
          marginVertical: 2,
        }}>{`✅ ${result.description}`}</Text>
    );
  }
  return (
    <View
      layout={{ borderWidth: 1, padding: 5, marginVertical: 5 }}
      style={{ cornerRadius: 5, borderColor: colors.darkgray }}>
      <Text fontSize={9}>{`❌ [${result.description}]`}</Text>
      <Text fontSize={9} color={colors.red}>
        {result.errorMsg ?? ''}
      </Text>
    </View>
  );
}
